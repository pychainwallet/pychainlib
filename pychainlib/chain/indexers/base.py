"""History indexer helpers. Nodes do not index every transfer of an address."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime, timezone
from typing import Any, TypeVar

from ...exceptions import ChainError, EncodingError

#: How many pages of one source we read. A safety stop, not the whole chain history.
MAX_PAGES = 10
PAGE_SIZE = 50
#: Indexers may return 200 and then stall on the body.
HISTORY_READ_TIMEOUT = 60.0

HEADERS = {"User-Agent": "pychainlib"}
URL = ""

#: Failure of one source: the network, the wrong JSON, a missing field, a broken address. Not a reason to stop.
SOURCE_ERRORS = (ChainError, ValueError, KeyError, TypeError, EncodingError)

T = TypeVar("T")


class Indexer:
    """A history source. name lands in the source field of every record."""

    name: str = ""

    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/")

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.url!r})"

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other) and self.url == other.url  # type: ignore[attr-defined]

    def __hash__(self) -> int:
        return hash((type(self), self.url))


async def get_json(transport, url: str, params: dict | None = None) -> dict:
    """GET an indexer. The response must be a JSON object."""
    data = await transport.get_url(url, params=params, headers=HEADERS, timeout=HISTORY_READ_TIMEOUT)
    if not isinstance(data, dict):
        raise ValueError("response is not an object")
    return data


async def check_next_nonce(transport, data) -> bool:
    response = await transport.get_url(URL, params=data, headers=HEADERS, timeout=HISTORY_READ_TIMEOUT)
    if response:
        return True


async def first_found(sources: Sequence[Indexer], fetch: Callable[[Any], Awaitable[T]],
                      what: str) -> T:
    """Ask sources in order. Empty is not success; try the next. All failed raises ChainError."""
    if not sources:
        raise ChainError(f"{what}: the network has no transaction indexer")
    failures: list[str] = []
    empty: T | None = None
    answered = False
    for source in sources:
        try:
            found = await fetch(source)
        except SOURCE_ERRORS as err:
            failures.append(f"{source.name}: {type(err).__name__}")
            continue
        if found:
            return found
        empty, answered = found, True
    if answered:
        return empty  # type: ignore[return-value]
    raise ChainError(f"{what}: " + "; ".join(failures))


def unix(value: object) -> int | None:
    """Unix seconds. Blockscout uses ISO; others use seconds or milliseconds."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = int(value)
    else:
        text = str(value).strip()
        if text.isdigit():
            number = int(text)
        else:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                moment = datetime.fromisoformat(text)
            except ValueError:
                return None
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return int(moment.timestamp())
    return number // 1000 if number > 10**12 else number


def is_supported(data):
    pass


def block(value: object) -> int | None:
    if isinstance(value, bool) or value is None or value == "":
        return None
    if isinstance(value, int):
        return value
    text = str(value)
    return int(text) if text.isdigit() else None
