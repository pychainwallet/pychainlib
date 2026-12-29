"""TronGrid and Tronscan indexers. Without an API key TronGrid may stop after the first page."""

from __future__ import annotations

from ...tx.tron import address_base58
from ...exceptions import ChainError
from ..models import TronTokenTransfer, TronTransfer
from .base import MAX_PAGES, PAGE_SIZE, Indexer, block, get_json, unix


async def _collect(pages, parse) -> list:
    """Walk pages. A later-page failure keeps rows already downloaded."""
    found: list = []
    try:
        async for rows in pages:
            for row in rows:
                item = parse(row)
                if item is not None:
                    found.append(item)
    except (ChainError, ValueError):
        if not found:
            raise
    return found


class TronGridIndexer(Indexer):
    name = "trongrid"

    async def transfers(self, transport, address: str) -> list[TronTransfer]:
        url = f"{self.url}/accounts/{address}/transactions"
        return await _collect(self._pages(transport, url), self._transfer)

    async def token_transfers(self, transport, address: str) -> list[TronTokenTransfer]:
        url = f"{self.url}/accounts/{address}/transactions/trc20"
        return await _collect(self._pages(transport, url), self._token)

    async def _pages(self, transport, url: str):
        params: dict = {"limit": PAGE_SIZE, "order_by": "block_timestamp,desc"}
        for _ in range(MAX_PAGES):
            data = await get_json(transport, url, params)
            if data.get("success") is False:
                raise ValueError(data.get("error") or "success=false")
            rows = data.get("data") or []
            if not isinstance(rows, list):
                raise ValueError("history is not a list")
            yield rows
            fingerprint = (data.get("meta") or {}).get("fingerprint")
            if not fingerprint or len(rows) < PAGE_SIZE:
                return
            params = {**params, "fingerprint": fingerprint}

    def _transfer(self, row: dict) -> TronTransfer | None:
        contract = ((row.get("raw_data") or {}).get("contract") or [{}])[0]
        if contract.get("type") != "TransferContract":
            return None
        value = (contract.get("parameter") or {}).get("value") or {}
        ret = row.get("ret") or []
        code = (ret[0].get("contractRet") if ret else None) or "SUCCESS"
        return TronTransfer(
            tx_hash=row["txID"],
            sender=address_base58(value["owner_address"]),
            recipient=address_base58(value["to_address"]),
            value_sun=int(value["amount"]),
            timestamp=unix(row.get("block_timestamp") or (row.get("raw_data") or {}).get("timestamp")),
            success=code == "SUCCESS",
            block_number=block(row.get("blockNumber")),
            source=self.name,
        )

    def _token(self, row: dict) -> TronTokenTransfer | None:
        info = row.get("token_info") or {}
        contract = info.get("address") or ""
        if not contract or row.get("type") not in (None, "Transfer"):
            return None
        return TronTokenTransfer(
            tx_hash=row["transaction_id"],
            sender=address_base58(row["from"]),
            recipient=address_base58(row["to"]),
            amount=int(row["value"]),
            contract=address_base58(contract),
            timestamp=unix(row.get("block_timestamp")),
            success=True,
            block_number=block(row.get("block")),
            source=self.name,
        )


class TronscanIndexer(Indexer):
    name = "tronscan"

    async def transfers(self, transport, address: str) -> list[TronTransfer]:
        url = f"{self.url}/api/trx/transfer"
        return await _collect(self._pages(transport, url, {"address": address}, "data"), self._transfer)

    async def token_transfers(self, transport, address: str) -> list[TronTokenTransfer]:
        url = f"{self.url}/api/token_trc20/transfers"
        return await _collect(
            self._pages(transport, url, {"relatedAddress": address}, "token_transfers"), self._token)

    async def _pages(self, transport, url: str, query: dict, key: str):
        for page in range(MAX_PAGES):
            data = await get_json(transport, url, {
                "sort": "-timestamp", "limit": PAGE_SIZE, "start": page * PAGE_SIZE, **query,
            })
            rows = data.get(key) or data.get("data") or []
            if not isinstance(rows, list):
                raise ValueError("history is not a list")
            yield rows
            if len(rows) < PAGE_SIZE:
                return

    def _transfer(self, row: dict) -> TronTransfer | None:
        info = row.get("tokenInfo") or {}
        # Native TRX is tokenId "_". TRC-10 is skipped.
        if info.get("tokenId") not in (None, "", "_"):
            return None
        if info.get("tokenAbbr") not in (None, "", "trx", "TRX"):
            return None
        return TronTransfer(
            tx_hash=row["transactionHash"],
            sender=address_base58(row["transferFromAddress"]),
            recipient=address_base58(row["transferToAddress"]),
            value_sun=int(row["amount"]),
            timestamp=unix(row.get("timestamp")),
            success=row.get("contractRet", "SUCCESS") == "SUCCESS" and not row.get("revert"),
            block_number=block(row.get("block")),
            source=self.name,
        )

    def _token(self, row: dict) -> TronTokenTransfer | None:
        contract = row.get("contract_address") or (row.get("tokenInfo") or {}).get("tokenId") or ""
        if not contract or contract == "_":
            return None
        amount = row.get("quant")
        if amount is None:
            amount = row.get("amount")
        stamp = row.get("block_ts") if row.get("block_ts") is not None else row.get("timestamp")
        return TronTokenTransfer(
            tx_hash=row.get("transaction_id") or row["transactionHash"],
            sender=address_base58(row.get("from_address") or row["transferFromAddress"]),
            recipient=address_base58(row.get("to_address") or row["transferToAddress"]),
            amount=int(amount),
            contract=address_base58(contract),
            timestamp=unix(stamp),
            success=row.get("contractRet", "SUCCESS") == "SUCCESS" and not row.get("revert"),
            block_number=block(row.get("block")),
            source=self.name,
        )
