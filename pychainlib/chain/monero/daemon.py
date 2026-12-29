"""monerod client. Restricted public nodes. Lagging nodes are skipped after a height sample."""

from __future__ import annotations

import asyncio
import json
import random
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx

from ...exceptions import ChainError, NoAnswerError, RpcError
from ..transport import DEAD_COOLDOWN, RestTransport
from .blobs import parse_block, parse_transaction, tx_as_scan_dict
from .epee import dumps as epee_dumps
from .epee import loads as epee_loads

#: Mainnet genesis. Required in block_ids.
MAINNET_GENESIS = bytes.fromhex(
    "418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3")
#: Restricted /get_blocks.bin cap.
MAX_BLOCKS_PER_REQUEST = 1000
BLOCKS_BIN_TIMEOUT = 120.0
#: First refresh: blocks and pool, as wallet2.
BLOCKS_AND_POOL = 1
BLOCKS_ONLY = 0
Trace = Callable[[str], None]


#: Short connect: dead GUI IPs must not hold the full timeout.
CONNECT_TIMEOUT = 3.0
MAX_NODE_ATTEMPTS = 15
HEIGHT_SAMPLE = 5
MAX_LAG_BLOCKS = 8


def normalize_daemon_url(url: str) -> str:
    """Normalize URL. GUI IP:port without a scheme is HTTP."""
    cleaned = url.strip().rstrip("/")
    if cleaned.endswith("/json_rpc"):
        cleaned = cleaned[: -len("/json_rpc")]
    if not cleaned:
        raise ChainError("empty Monero node URL")
    if "://" not in cleaned:
        if ":" not in cleaned:
            cleaned = f"{cleaned}:18081"
        cleaned = "http://" + cleaned
    return cleaned


class MoneroDaemon:
    """One or more Monero daemon nodes."""

    def __init__(self, urls: Sequence[str], *, timeout: float = 45.0,
                 client: httpx.AsyncClient | None = None,
                 trace: Trace | None = None,
                 shuffle: bool | None = None) -> None:
        cleaned = [normalize_daemon_url(url) for url in urls]
        mix = (len(cleaned) > 1) if shuffle is None else shuffle
        if mix:
            cleaned = list(cleaned)
            random.shuffle(cleaned)
        self._trace = trace
        self._transport = RestTransport(
            cleaned, timeout=timeout, client=client, trace=trace,
            connect_timeout=CONNECT_TIMEOUT,
            max_attempts=MAX_NODE_ATTEMPTS if len(cleaned) > 1 else None,
            failover_http_errors=True)
        self._say(f"daemon: nodes={len(cleaned)}")
        if len(cleaned) <= 8:
            self._say("daemon: node order after shuffle:")
            for index, url in enumerate(cleaned, start=1):
                self._say(f"daemon:   {index}. {url}")
        self._say(f"daemon: first node {self.current_url}")

    @property
    def current_url(self) -> str:
        return self._transport.current_url

    def _say(self, text: str) -> None:
        if self._trace is not None:
            self._trace(text)

    def _say_json(self, title: str, payload: Any) -> None:
        self._say(title)
        self._say(_short_json(payload))

    async def json_rpc(self, method: str, params: dict | None = None) -> Any:
        """/json_rpc. Monero params are an object."""
        payload = {"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}
        self._say_json(f"daemon.json_rpc → {method}  node={self.current_url}", payload)
        started = time.perf_counter()
        answer = await self._transport.post_json("/json_rpc", payload)
        self._say(f"daemon.json_rpc ← {method}  node={self.current_url}  {time.perf_counter() - started:.3f}s")
        if method == "get_block" and isinstance(answer, dict):
            result = answer.get("result") if isinstance(answer.get("result"), dict) else answer
            header = result.get("block_header") if isinstance(result, dict) else {}
            self._say_json(f"daemon.json_rpc body {method}", {
                "height": (header or {}).get("height"),
                "hash": (header or {}).get("hash"),
                "timestamp": (header or {}).get("timestamp"),
                "num_txes": (header or {}).get("num_txes"),
                "status": result.get("status") if isinstance(result, dict) else None,
            })
        else:
            self._say_json(f"daemon.json_rpc body {method}", answer)
        if not isinstance(answer, dict):
            raise ChainError(f"{method}: Monero node returned not a JSON-RPC object")
        error = answer.get("error")
        if error is not None:
            if not isinstance(error, dict):
                error = {"message": str(error)}
            raise RpcError(f"{method}: {error.get('message')} (code {error.get('code')})")
        return answer.get("result")

    async def other(self, path: str, payload: dict) -> dict:
        """POST a non-JSON-RPC path."""
        self._say_json(f"daemon.other → {path}  node={self.current_url}", payload)
        started = time.perf_counter()
        answer = await self._transport.post_json(path, payload)
        self._say(f"daemon.other ← {path}  node={self.current_url}  {time.perf_counter() - started:.3f}s")
        self._say_json(f"daemon.other body {path}", answer)
        if not isinstance(answer, dict):
            raise ChainError(f"{path}: Monero node returned not an object")
        status = answer.get("status")
        if status not in (None, "OK"):
            raise ChainError(f"{path}: {status}")
        return answer

    async def get_info(self, *, min_height: int | None = None) -> dict:
        """Pick a live mainnet node near the best sampled height."""
        last_error: Exception | None = None
        attempts = min(len(self._transport._urls), MAX_NODE_ATTEMPTS)
        seen: list[tuple[str, dict, int]] = []
        for _ in range(max(attempts, 1)):
            url = self.current_url
            try:
                result = await self._info_here()
            except NoAnswerError as err:
                last_error = err
                self._transport.penalize_current()
                continue
            except ChainError as err:
                last_error = err
                self._transport.penalize_current()
                continue
            if result.get("nettype") not in (None, "mainnet") or result.get("busy_syncing"):
                last_error = ChainError(
                    f"node {url} is not ready: "
                    f"nettype={result.get('nettype')} busy_syncing={result.get('busy_syncing')}")
                self._say(f"daemon.get_info: skip {url}: {last_error}")
                self._transport.penalize_current()
                continue
            height = int(result.get("height") or 0)
            if min_height is not None and height < min_height:
                last_error = ChainError(
                    f"node {url} is lagging: height={height}, need {min_height}")
                self._say(f"daemon.get_info: skip {url}: {last_error}")
                self._transport.penalize_current()
                continue
            seen.append((url, result, height))
            if len(seen) >= HEIGHT_SAMPLE or len(self._transport._urls) == 1:
                break
            self._transport.penalize_current(seconds=0)
        if not seen:
            if last_error is not None:
                raise last_error
            raise ChainError("get_info: empty response")
        best = max(height for _, _, height in seen)
        chosen_url, chosen, chosen_height = max(seen, key=lambda item: item[2])
        for url, _, height in seen:
            if height + MAX_LAG_BLOCKS < best:
                self._say(f"daemon.get_info: lag {url} height={height} best={best}")
                self._transport._dead_until[url] = time.monotonic() + DEAD_COOLDOWN
        self._transport.use_url(chosen_url)
        self._say(f"daemon.get_info: use {chosen_url} height={chosen_height} best={best}")
        return chosen

    async def _info_here(self) -> dict:
        """get_info on the current node only."""
        payload = {"jsonrpc": "2.0", "id": "0", "method": "get_info", "params": {}}
        self._say_json(f"daemon.json_rpc → get_info  node={self.current_url}", payload)
        answer = await self._transport.post_json_here("/json_rpc", payload)
        if not isinstance(answer, dict):
            raise ChainError("get_info: Monero node returned not a JSON-RPC object")
        if answer.get("error") is not None:
            raise ChainError(f"get_info: {answer.get('error')}")
        result = answer.get("result")
        if not isinstance(result, dict):
            raise ChainError("get_info: empty response")
        self._say_json("daemon.json_rpc body get_info", {
            "height": result.get("height"),
            "nettype": result.get("nettype"),
            "busy_syncing": result.get("busy_syncing"),
        })
        return result

    async def get_block(self, height: int) -> dict:
        result = await self.json_rpc("get_block", {"height": height})
        if not isinstance(result, dict):
            raise ChainError(f"get_block {height}: empty response")
        return result

    async def get_blocks_bin(self, start_height: int, *,
                             max_block_count: int = MAX_BLOCKS_PER_REQUEST,
                             block_ids: Sequence[bytes] | None = None,
                             requested_info: int = BLOCKS_ONLY) -> dict:
        """Parsed /get_blocks.bin batch from start_height. Restricted nodes cap at 1000."""
        if start_height < 0:
            raise ChainError("Monero block height is never negative")
        ids = list(block_ids) if block_ids else [MAINNET_GENESIS]
        fields = {
            "client": b"",
            "requested_info": int(requested_info),
            "block_ids": b"".join(ids),
            "start_height": int(start_height),
            "prune": True,
            "no_miner_tx": False,
            "block_ids_exclusive": False,
            "pool_info_since": 0,
            "max_block_count": int(max_block_count),
        }
        request = epee_dumps(fields)
        self._say_json(
            f"daemon.get_blocks_bin → start={start_height}  node={self.current_url}  ({len(request)} epee bytes)",
            {
                "start_height": fields["start_height"],
                "max_block_count": fields["max_block_count"],
                "prune": True,
                "requested_info": fields["requested_info"],
                "block_ids": [item.hex() for item in ids],
            },
        )
        started = time.perf_counter()
        raw = await self._transport.post_bytes(
            "/get_blocks.bin", request, timeout=BLOCKS_BIN_TIMEOUT)
        self._say(
            f"daemon.get_blocks_bin ← node={self.current_url}  {len(raw)} epee bytes  "
            f"{time.perf_counter() - started:.3f}s")
        self._say("daemon.get_blocks_bin: parse epee and block blobs")
        decoded = await asyncio.to_thread(_decode_blocks_bin, raw, start_height)
        self._say_json("daemon.get_blocks_bin summary", decoded["summary"])
        self._say(f"daemon.get_blocks_bin: parsed {decoded['summary']['blocks']} blocks")
        decoded.pop("summary", None)
        return decoded

    async def get_hashes_bin(self, start_height: int, *,
                             block_ids: Sequence[bytes] | None = None) -> dict:
        """Block hashes without transactions."""
        if start_height < 0:
            raise ChainError("Monero block height is never negative")
        ids = list(block_ids) if block_ids else [MAINNET_GENESIS]
        fields = {
            "block_ids": b"".join(ids),
            "start_height": int(start_height),
        }
        request = epee_dumps(fields)
        self._say_json(
            f"daemon.get_hashes_bin → start={start_height}  node={self.current_url}  ({len(request)} epee bytes)",
            {"start_height": fields["start_height"], "block_ids": [item.hex() for item in ids]},
        )
        started = time.perf_counter()
        raw = await self._transport.post_bytes(
            "/get_hashes.bin", request, timeout=BLOCKS_BIN_TIMEOUT)
        self._say(
            f"daemon.get_hashes_bin ← {len(raw)} epee bytes  {time.perf_counter() - started:.3f}s")
        answer = epee_loads(raw)
        status = _as_text(answer.get("status"))
        if status not in ("", "OK"):
            raise ChainError(f"get_hashes.bin: {status}")
        hashes = _split_hash_blob(answer.get("m_block_ids") or answer.get("block_ids"))
        return {
            "start_height": int(answer.get("start_height") or start_height),
            "current_height": int(answer.get("current_height") or 0),
            "hashes": hashes,
        }

    async def get_transactions(self, hashes: Sequence[str]) -> list[dict]:
        if not hashes:
            return []
        answer = await self.other("/get_transactions", {
            "txs_hashes": list(hashes),
            "decode_as_json": True,
        })
        missed = answer.get("missed_tx") or []
        if missed:
            raise ChainError(f"the node did not return transactions: {missed[:3]}")
        return list(answer.get("txs") or [])

    async def get_pool_hashes(self) -> list[str]:
        answer = await self.other("/get_transaction_pool_hashes", {})
        return list(answer.get("tx_hashes") or [])

    async def key_images_spent(self, images: Sequence[str]) -> list[int]:
        if not images:
            return []
        answer = await self.other("/is_key_image_spent", {"key_images": list(images)})
        status = list(answer.get("spent_status") or [])
        if len(status) != len(images):
            raise ChainError("is_key_image_spent: response length did not match the request")
        return [int(item) for item in status]

    async def fee_estimate(self) -> dict:
        result = await self.json_rpc("get_fee_estimate")
        if not isinstance(result, dict):
            raise ChainError("get_fee_estimate: empty response")
        return result

    async def output_distribution(self) -> dict:
        """RingCT output counts per height, for decoy selection."""
        result = await self.json_rpc("get_output_distribution", {
            "amounts": [0],
            "from_height": 0,
            "to_height": 0,
            "cumulative": True,
            "binary": False,
        })
        if not isinstance(result, dict):
            raise ChainError("get_output_distribution: empty response")
        distributions = result.get("distributions") or []
        if not distributions:
            raise ChainError("get_output_distribution: the node did not return a distribution")
        item = distributions[0]
        if int(item.get("amount") or 0) != 0:
            raise ChainError("get_output_distribution: expected a RingCT distribution")
        return {
            "start_height": int(item.get("start_height") or 0),
            "distribution": [int(value) for value in (item.get("distribution") or [])],
            "base": int(item.get("base") or 0),
        }

    async def get_outs(self, indices: list[int]) -> list[dict]:
        """/get_outs in batches of 1000, as wallet2."""
        found: list[dict] = []
        for offset in range(0, len(indices), 1000):
            chunk = indices[offset:offset + 1000]
            answer = await self.other("/get_outs", {
                "outputs": [{"amount": 0, "index": int(index)} for index in chunk],
                "get_txid": False,
            })
            outs = list(answer.get("outs") or [])
            if len(outs) != len(chunk):
                raise ChainError("get_outs: the node returned a different number of outputs than asked")
            found.extend(outs)
        return found

    async def send_raw_transaction(self, tx_as_hex: str) -> dict:
        """Send to the current node only. The first node may already have accepted the bytes."""
        payload = {"tx_as_hex": tx_as_hex, "do_not_relay": False}
        self._say_json(f"daemon.other → /sendrawtransaction  node={self.current_url}", {
            "tx_as_hex": f"{len(tx_as_hex)} hex",
            "do_not_relay": False,
        })
        answer = await self._transport.post_json_here("/sendrawtransaction", payload)
        if not isinstance(answer, dict):
            raise ChainError("/sendrawtransaction: Monero node returned not an object")
        self._say_json("daemon.other body /sendrawtransaction", {
            "status": answer.get("status"),
            "tx_hash": answer.get("tx_hash"),
            "double_spend": answer.get("double_spend"),
            "reason": answer.get("reason"),
        })
        return answer

    async def transaction_known(self, tx_hash: str) -> bool:
        """True if the node knows the tx. Silence is treated as not seen."""
        return await self.transaction_seen(tx_hash) is True

    async def transaction_seen(self, tx_hash: str) -> bool | None:
        """True if seen, False if none, None if no answer."""
        if not tx_hash:
            return False
        try:
            answer = await self.other("/get_transactions", {
                "txs_hashes": [tx_hash],
                "decode_as_json": False,
            })
        except (ChainError, NoAnswerError):
            return None
        if not isinstance(answer, dict):
            return None
        txs = answer.get("txs") or []
        if any((item.get("tx_hash") or "") == tx_hash for item in txs):
            return True
        missed = answer.get("missed_tx") or []
        if tx_hash in missed or not txs:
            return False
        return False

    async def aclose(self) -> None:
        await self._transport.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()


def _decode_blocks_bin(raw: bytes, start_height: int) -> dict:
    """Parse /get_blocks.bin. Safe to call from a thread."""
    answer = epee_loads(raw)
    blocks = answer.get("blocks") or []
    tx_count = 0
    for entry in blocks:
        if isinstance(entry, dict):
            tx_count += len(entry.get("txs") or [])
    summary = {
        "status": _as_text(answer.get("status")),
        "start_height": answer.get("start_height"),
        "current_height": answer.get("current_height"),
        "blocks": len(blocks),
        "txs": tx_count,
        "output_indices": len(answer.get("output_indices") or []),
        "pool_info_extent": answer.get("pool_info_extent"),
    }
    status = _as_text(answer.get("status"))
    if status not in ("", "OK"):
        raise ChainError(f"get_blocks.bin: {status}")
    indices = answer.get("output_indices") or []
    parsed = []
    for offset, entry in enumerate(blocks):
        parsed.append(_parse_complete_entry(
            entry, indices[offset] if offset < len(indices) else None))
    pool = []
    for item in answer.get("txs") or answer.get("pool_txs") or []:
        if isinstance(item, dict):
            pool.append(item)
    return {
        "start_height": int(answer.get("start_height") or start_height),
        "current_height": int(answer.get("current_height") or 0),
        "blocks": parsed,
        "pool": pool,
        "pool_info_extent": int(answer.get("pool_info_extent") or 0),
        "summary": summary,
    }


def _parse_complete_entry(entry: dict, output_indices: dict | None) -> dict:
    """Parse one block_complete_entry."""
    if not isinstance(entry, dict):
        raise ChainError("get_blocks.bin: block arrived not as an object")
    block_blob = entry.get("block") or b""
    if not isinstance(block_blob, (bytes, bytearray)):
        raise ChainError("get_blocks.bin: block blob is not bytes")
    block = parse_block(bytes(block_blob))
    pruned = bool(entry.get("pruned"))
    raw_txs = entry.get("txs") or []
    tx_indices = []
    if isinstance(output_indices, dict):
        tx_indices = output_indices.get("indices") or []
    miner_indices = _indices_of(tx_indices, 0)
    miner = tx_as_scan_dict(
        block["miner"], tx_hash=block["miner_tx_hash"], output_indices=miner_indices)
    txs = [miner]
    hashes = block["tx_hashes"]
    if len(raw_txs) != len(hashes):
        raise ChainError("get_blocks.bin: transaction count did not match the block")
    for index, item in enumerate(raw_txs):
        blob, prunable = _tx_blob_and_prunable(item, pruned)
        parsed = parse_transaction(blob, prunable_hash=prunable)
        expected = hashes[index]
        # Restricted pruned /get_blocks.bin often zeros prunable_hash; use the block hash list.
        txs.append(tx_as_scan_dict(
            parsed, tx_hash=expected, output_indices=_indices_of(tx_indices, index + 1)))
    return {
        "hash": block["hash"],
        "timestamp": block["timestamp"],
        "miner_tx_hash": block["miner_tx_hash"],
        "tx_hashes": hashes,
        "txs": txs,
        "block_header": {"hash": block["hash"], "timestamp": block["timestamp"]},
    }


def _tx_blob_and_prunable(item, pruned: bool) -> tuple[bytes, bytes | None]:
    if pruned:
        if not isinstance(item, dict):
            raise ChainError("get_blocks.bin: pruned transaction arrived not as an object")
        blob = item.get("blob") or b""
        prunable = item.get("prunable_hash") or b""
        if not isinstance(blob, (bytes, bytearray)) or not isinstance(prunable, (bytes, bytearray)):
            raise ChainError("get_blocks.bin: transaction blob is not bytes")
        if len(prunable) != 32:
            raise ChainError("get_blocks.bin: prunable_hash is not 32 bytes")
        return bytes(blob), bytes(prunable)
    if isinstance(item, dict):
        blob = item.get("blob") or b""
    else:
        blob = item
    if not isinstance(blob, (bytes, bytearray)):
        raise ChainError("get_blocks.bin: transaction blob is not bytes")
    return bytes(blob), None


def _split_hash_blob(value) -> list[str]:
    """m_block_ids is one blob, 32 bytes per hash."""
    if value is None:
        return []
    if isinstance(value, (bytes, bytearray)):
        blob = bytes(value)
        if len(blob) % 32:
            raise ChainError("get_hashes.bin: hash list length is not a multiple of 32")
        return [blob[offset:offset + 32].hex() for offset in range(0, len(blob), 32)]
    hashes = []
    for item in value:
        if isinstance(item, (bytes, bytearray)) and len(item) == 32:
            hashes.append(bytes(item).hex())
        elif isinstance(item, str):
            hashes.append(item)
    return hashes


def _as_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return "" if value is None else str(value)


def _short_json(payload: Any, limit: int = 4000) -> str:
    """JSON for the log, truncated."""
    text = json.dumps(_plain(payload), ensure_ascii=False, indent=2)
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… truncated, {len(text)} characters total"


def _plain(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex() if len(value) <= 64 else f"<{len(value)} bytes>"
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        if len(value) > 12:
            return [_plain(item) for item in value[:12]] + [f"… {len(value) - 12} more"]
        return [_plain(item) for item in value]
    return value


def _indices_of(tx_indices: list, position: int) -> list[int]:
    if position >= len(tx_indices):
        return []
    item = tx_indices[position]
    if isinstance(item, dict):
        return [int(value) for value in (item.get("indices") or [])]
    return []
