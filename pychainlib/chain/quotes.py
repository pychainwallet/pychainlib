"""USD prices from CoinGecko. One request for the whole ticker list."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from decimal import Decimal

import httpx

from ..exceptions import QuoteError

_URL = "https://api.coingecko.com/api/v3/simple/price"
_SEARCH_URL = "https://api.coingecko.com/api/v3/search"
_CHART_URL = "https://api.coingecko.com/api/v3/coins/{coin_id}/market_chart"
_TOKEN_URL = "https://api.coingecko.com/api/v3/simple/token_price/{platform}"
_TOKEN_CHART_URL = "https://api.coingecko.com/api/v3/coins/{platform}/contract/{contract}/market_chart"

#: Network → the name CoinGecko uses in contract queries.
TOKEN_PLATFORMS = {"ethereum": "ethereum", "bsc": "binance-smart-chain", "tron": "tron"}

# A ticker we already found by search. The next price request goes straight to the price.
_found_ids: dict[str, str] = {}

COINGECKO_IDS: dict[str, str] = {
    "BTC": "bitcoin",
    "ETH": "ethereum",
    "BNB": "binancecoin",
    "SOL": "solana",
    "TRX": "tron",
    "USDT": "tether",
    "USDC": "usd-coin",
    "DAI": "dai",
    "WBTC": "wrapped-bitcoin",
    "WETH": "weth",
    "UNI": "uniswap",
    "LINK": "chainlink",
    "AAVE": "aave",
    "USDD": "usdd",
    "TUSD": "true-usd",
    "WTRX": "wrapped-tron",
    "JST": "just",
    "SUN": "sun-token",
    "BTT": "bittorrent",
    "WIN": "wink",
    "NFT": "apenft",
}


async def usd_prices(tokens: Sequence[str], *,
                     ids: Mapping[str, str] | None = None,
                     client: httpx.AsyncClient | None = None) -> dict[str, Decimal]:
    """USD prices. Keys are uppercase tickers in call order. Empty list returns {}."""
    table = dict(COINGECKO_IDS)
    if ids:
        table.update({symbol.upper(): gecko_id for symbol, gecko_id in ids.items()})

    wanted: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        symbol = token.strip().upper()
        if not symbol or any(char.isspace() for char in symbol):
            raise QuoteError(f"ticker {token!r} must be a single word, for example BTC")
        if symbol in seen:
            continue
        if symbol not in table:
            raise QuoteError(
                f"no price for {symbol}: pass ids={{{symbol!r}: 'id-on-coingecko'}}"
            )
        seen.add(symbol)
        wanted.append(symbol)
    if not wanted:
        return {}

    own_client = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        response = await client.get(_URL, params={
            "ids": ",".join(table[symbol] for symbol in wanted),
            "vs_currencies": "usd",
        })
        if response.status_code != 200:
            raise QuoteError(f"CoinGecko answered HTTP {response.status_code}")
        try:
            raw = json.loads(response.text, parse_float=Decimal)
        except ValueError as err:
            raise QuoteError("CoinGecko did not send JSON") from err
        result: dict[str, Decimal] = {}
        for symbol in wanted:
            gecko_id = table[symbol]
            try:
                usd = raw[gecko_id]["usd"]
            except (KeyError, TypeError):
                raise QuoteError(f"CoinGecko did not send a price for {symbol}") from None
            result[symbol] = usd if isinstance(usd, Decimal) else Decimal(str(usd))
        return result
    except httpx.HTTPError as err:
        raise QuoteError(f"CoinGecko did not answer: {err}") from err
    finally:
        if own_client:
            await client.aclose()


async def usd_price_of(symbol: str, *, client: httpx.AsyncClient | None = None) -> Decimal:
    """One price. Unknown tickers are searched; ties take the higher market-cap rank."""
    text = _ticker(symbol)
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        extra = await _ids_for(text, client)
        prices = await usd_prices([text], ids=extra, client=client)
        return prices[text]
    finally:
        if own_client:
            await client.aclose()


async def usd_token_price(network: str, contract: str, *,
                          client: httpx.AsyncClient | None = None) -> Decimal:
    """Token price by contract. Do not price by ticker: a fake BTC would match bitcoin."""
    platform = _platform(network)
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        raw = await _get_json(client, _TOKEN_URL.format(platform=platform),
                              {"contract_addresses": contract, "vs_currencies": "usd"})
        found = {str(key).lower(): value for key, value in raw.items()} if isinstance(raw, dict) else {}
        usd = (found.get(contract.lower()) or {}).get("usd")
        if usd is None:
            raise QuoteError(f"CoinGecko does not know the contract {contract}")
        return usd if isinstance(usd, Decimal) else Decimal(str(usd))
    finally:
        if own_client:
            await client.aclose()


async def usd_token_chart(network: str, contract: str, *, days: int = 7,
                          client: httpx.AsyncClient | None = None) -> list[tuple[int, Decimal]]:
    """Token price chart by contract address. Same shape as usd_chart."""
    platform = _platform(network)
    _check_days(days)
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        raw = await _get_json(client, _TOKEN_CHART_URL.format(platform=platform, contract=contract),
                              {"vs_currency": "usd", "days": str(days)})
        return _chart_points(raw, contract)
    finally:
        if own_client:
            await client.aclose()


async def usd_chart(symbol: str, *, days: int = 7,
                    client: httpx.AsyncClient | None = None) -> list[tuple[int, Decimal]]:
    """[(unix milliseconds, price), ...]. days is 1, 7, 30, or 365."""
    text = _ticker(symbol)
    _check_days(days)
    own_client = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        extra = await _ids_for(text, client)
        coin_id = extra.get(text) or COINGECKO_IDS[text]
        raw = await _get_json(client, _CHART_URL.format(coin_id=coin_id),
                              {"vs_currency": "usd", "days": str(days)})
        return _chart_points(raw, text)
    finally:
        if own_client:
            await client.aclose()


def _check_days(days: int) -> None:
    if not isinstance(days, int) or isinstance(days, bool) or days <= 0:
        raise QuoteError("chart days must be a positive integer, for example 7")


def _platform(network: str) -> str:
    platform = TOKEN_PLATFORMS.get(network.strip().lower())
    if platform is None:
        raise QuoteError(f"no price by contract for the network {network!r}")
    return platform


async def _get_json(client: httpx.AsyncClient, url: str, params: dict):
    """GET CoinGecko. Failures are QuoteError. Floats parse as Decimal."""
    try:
        response = await client.get(url, params=params)
    except httpx.HTTPError as err:
        raise QuoteError(f"CoinGecko did not answer: {err}") from err
    if response.status_code != 200:
        raise QuoteError(f"CoinGecko answered HTTP {response.status_code}")
    try:
        return json.loads(response.text, parse_float=Decimal)
    except ValueError as err:
        raise QuoteError("CoinGecko did not send JSON") from err


def _chart_points(raw, what: str) -> list[tuple[int, Decimal]]:
    """market_chart to [(milliseconds, price), ...]."""
    prices = raw.get("prices") if isinstance(raw, dict) else None
    if not isinstance(prices, list) or not prices:
        raise QuoteError(f"CoinGecko did not send a chart for {what}")
    points: list[tuple[int, Decimal]] = []
    for item in prices:
        if not isinstance(item, list) or len(item) < 2:
            continue
        stamp, price = item[0], item[1]
        if not isinstance(stamp, (int, float)):
            continue
        points.append((int(stamp), price if isinstance(price, Decimal) else Decimal(str(price))))
    if not points:
        raise QuoteError(f"CoinGecko did not send a chart for {what}")
    return points


def _ticker(symbol: str) -> str:
    text = symbol.strip().upper()
    if not text or any(char.isspace() for char in text):
        raise QuoteError(f"ticker {symbol!r} must be a single word, for example BTC")
    return text


async def _ids_for(symbol: str, client: httpx.AsyncClient) -> dict[str, str]:
    """CoinGecko id for a ticker that is not in the built-in table."""
    if symbol in COINGECKO_IDS:
        return {}
    gecko_id = _found_ids.get(symbol)
    if gecko_id is None:
        gecko_id = await _search_ticker(symbol, client)
        _found_ids[symbol] = gecko_id
    return {symbol: gecko_id}


async def _search_ticker(symbol: str, client: httpx.AsyncClient) -> str:
    """CoinGecko id for a ticker."""
    try:
        response = await client.get(_SEARCH_URL, params={"query": symbol})
    except httpx.HTTPError as err:
        raise QuoteError(f"CoinGecko did not answer: {err}") from err
    if response.status_code != 200:
        raise QuoteError(f"CoinGecko answered HTTP {response.status_code}")
    try:
        raw = response.json()
    except ValueError as err:
        raise QuoteError("CoinGecko did not send JSON") from err
    coins = raw.get("coins") if isinstance(raw, dict) else None
    if not isinstance(coins, list):
        raise QuoteError(f"CoinGecko does not know the ticker {symbol}")
    matches = [
        coin for coin in coins
        if isinstance(coin, dict) and str(coin.get("symbol") or "").upper() == symbol
        and isinstance(coin.get("id"), str) and coin.get("id")
    ]
    if not matches:
        raise QuoteError(f"CoinGecko does not know the ticker {symbol}")

    def rank(coin: dict) -> int:
        place = coin.get("market_cap_rank")
        if isinstance(place, int) and not isinstance(place, bool) and place > 0:
            return place
        return 10**9

    return min(matches, key=rank)["id"]
