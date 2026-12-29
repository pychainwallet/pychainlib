"""Blockscout and Routescan indexers. Token value_wei is token units. Dict keys are lowercase contracts."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..models import EthTransaction
from .base import MAX_PAGES, PAGE_SIZE, Indexer, block, get_json, unix

if TYPE_CHECKING:
    from ..config import Token


class BlockscoutIndexer(Indexer):
    """Blockscout API v2. Pages via next_page_params. batch_tokens is True."""

    name = "blockscout"
    batch_tokens = True

    async def transactions(self, transport, address: str) -> list[EthTransaction]:
        found: list[EthTransaction] = []
        async for item in self._pages(transport, f"{self.url}/addresses/{address}/transactions", None):
            found.append(EthTransaction(
                tx_hash=item["hash"],
                sender=(item.get("from") or {}).get("hash") or "",
                recipient=(item.get("to") or {}).get("hash"),
                value_wei=int(item.get("value") or 0),
                timestamp=unix(item.get("timestamp")),
                success=item.get("status") == "ok",
                block_number=block(item.get("block_number") or item.get("block")),
                source=self.name,
            ))
        return found

    async def token_transactions(self, transport, address: str, token: Token) -> list[EthTransaction]:
        grouped = await self.address_token_transactions(transport, address)
        return grouped.get(token.address.lower(), [])

    async def address_token_transactions(self, transport, address: str) -> dict[str, list[EthTransaction]]:
        found: dict[str, list[EthTransaction]] = {}
        url = f"{self.url}/addresses/{address}/token-transfers"
        async for item in self._pages(transport, url, {"type": "ERC-20"}):
            parsed = self._token_item(item)
            if parsed is not None:
                found.setdefault(parsed[0], []).append(parsed[1])
        return found

    async def _pages(self, transport, url: str, params: dict | None):
        for _ in range(MAX_PAGES):
            data = await get_json(transport, url, params)
            for item in data.get("items") or []:
                yield item
            next_page = data.get("next_page_params")
            if not next_page:
                return
            params = {**(params or {}), **next_page}

    def _token_item(self, item: dict) -> tuple[str, EthTransaction] | None:
        token = item.get("token") or {}
        contract = token.get("address_hash") or token.get("address") or ""
        if not contract:
            return None
        total = item.get("total") or {}
        return str(contract).lower(), EthTransaction(
            tx_hash=item.get("transaction_hash") or item.get("tx_hash") or item.get("hash") or "",
            sender=(item.get("from") or {}).get("hash") or "",
            recipient=(item.get("to") or {}).get("hash"),
            value_wei=int(total.get("value") or 0),
            timestamp=unix(item.get("timestamp")),
            success=True,
            block_number=block(item.get("block_number") or item.get("block")),
            source=self.name,
        )


class RoutescanIndexer(Indexer):
    """Routescan, Etherscan format. batch_tokens is False."""

    name = "routescan"
    batch_tokens = False

    async def transactions(self, transport, address: str) -> list[EthTransaction]:
        return [self._item(item) async for item in self._pages(transport, "txlist", address)]

    async def token_transactions(self, transport, address: str, token: Token) -> list[EthTransaction]:
        want = token.address.lower()
        found = []
        async for item in self._pages(transport, "tokentx", address, contractaddress=token.address):
            contract = (item.get("contractAddress") or "").lower()
            if contract and contract != want:
                continue
            found.append(self._item(item))
        return found

    async def address_token_transactions(self, transport, address: str) -> dict[str, list[EthTransaction]]:
        found: dict[str, list[EthTransaction]] = {}
        async for item in self._pages(transport, "tokentx", address):
            contract = (item.get("contractAddress") or "").lower()
            if contract:
                found.setdefault(contract, []).append(self._item(item))
        return found

    async def _pages(self, transport, action: str, address: str, **extra):
        for page in range(1, MAX_PAGES + 1):
            data = await get_json(transport, self.url, {
                "module": "account",
                "action": action,
                "address": address,
                **extra,
                "startblock": 0,
                "endblock": 99_999_999,
                "sort": "desc",
                "page": page,
                "offset": PAGE_SIZE,
            })
            # status 0 with an empty list is "no transactions". NOTOK with a string is a source failure.
            result = data.get("result")
            if str(data.get("status")) != "1":
                if (isinstance(result, list) and not result) or page > 1:
                    return          # keep rows already downloaded
                raise ValueError(f"{self.name}: {data.get('message')}: {result}")
            if not isinstance(result, list):
                raise ValueError(f"{self.name}: result is not a list")
            for item in result:
                yield item
            if len(result) < PAGE_SIZE:
                return

    def _item(self, item: dict) -> EthTransaction:
        return EthTransaction(
            tx_hash=item["hash"],
            sender=item.get("from") or "",
            recipient=item.get("to") or None,
            value_wei=int(item.get("value") or 0),
            timestamp=unix(item.get("timeStamp")),
            success=item.get("isError") != "1" and item.get("txreceipt_status", "1") != "0",
            block_number=block(item.get("blockNumber")),
            source=self.name,
        )
