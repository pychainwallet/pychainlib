"""Failover HTTP transports. 429 honors Retry-After. Request errors do not switch servers."""

import itertools
import re
import time
from collections.abc import Sequence
from typing import Any

import httpx

from ..exceptions import ChainError, NoAnswerError, RpcError

_RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}

#: Build/send timeout. A node may accept a tx and then stay silent.
SEND_TIMEOUT = 120.0

#: Server-side JSON-RPC failures. Request errors such as "nonce too low" do not failover.
_SERVER_RPC_CODES = {-32005, -32603}
_SERVER_RPC_TEXT = re.compile(
    r"rate limit|limit exceeded|limit reached|count exceeded|too many requests"
    r"|header not found|missing trie node|upstream|timeout|timed out"
    r"|capacity|try again|unavailable|busy|not synced|syncing",
    re.IGNORECASE,
)

#: How long to leave a server alone after a 429, if it did not name a deadline itself.
DEFAULT_COOLDOWN = 10.0
#: Cooldown after drop, timeout, or 5xx.
DEAD_COOLDOWN = 60.0
#: Tronscan: "suspended for N s".
_SUSPENDED = re.compile(r"suspended for (\d+)\s*s", re.IGNORECASE)


def cooldown_seconds(response: httpx.Response) -> float:
    """429 cooldown from Retry-After or 'suspended for N s'."""
    header = response.headers.get("retry-after", "").strip()
    if header.isdigit():
        return float(header)
    try:
        found = _SUSPENDED.search(response.text)
    except (httpx.ResponseNotRead, UnicodeDecodeError):
        found = None
    return float(found.group(1)) if found else DEFAULT_COOLDOWN


class _FailoverTransport:
    """Server list, current server, and HTTP client."""

    def __init__(self, urls: Sequence[str], *, timeout: float = 45.0,
                 client: httpx.AsyncClient | None = None,
                 trace=None, connect_timeout: float | None = None,
                 max_attempts: int | None = None,
                 failover_http_errors: bool = False) -> None:
        if not urls:
            raise ValueError("at least one URL is required")
        self._urls = list(urls)
        self._current = 0
        self._timeout = timeout
        self._connect_timeout = connect_timeout
        self._max_attempts = max_attempts
        self._failover_http_errors = failover_http_errors
        self._own_client = client is None
        client_timeout = timeout if connect_timeout is None else httpx.Timeout(timeout, connect=connect_timeout)
        self._client = client or httpx.AsyncClient(timeout=client_timeout)
        self._trace = trace
        self._closed_until: dict[str, float] = {}
        self._dead_until: dict[str, float] = {}

    def _say(self, text: str) -> None:
        if self._trace is not None:
            self._trace(text)

    def _waiting(self, url: str) -> float:
        """Seconds left on a 429 cooldown."""
        left = self._closed_until.get(httpx.URL(url).host, 0.0) - time.monotonic()
        return max(left, 0.0)

    def _note_limit(self, url: str, response: httpx.Response) -> None:
        """Record 429 cooldown. Retrying earlier can extend the ban."""
        if response.status_code == 429:
            self._closed_until[httpx.URL(url).host] = time.monotonic() + cooldown_seconds(response)

    def _limit(self, timeout: float | None) -> float | httpx.Timeout:
        """Request timeout. Never pass None to httpx (that waits forever)."""
        read = self._timeout if timeout is None else timeout
        if self._connect_timeout is None:
            return read
        connect = min(self._connect_timeout, read) if isinstance(read, (int, float)) else self._connect_timeout
        return httpx.Timeout(read, connect=connect)

    def penalize_current(self, seconds: float = DEAD_COOLDOWN) -> None:
        """Mark current node dead and rotate."""
        url = self._urls[self._current]
        self._dead_until[url] = time.monotonic() + seconds
        if len(self._urls) > 1:
            self._current = (self._current + 1) % len(self._urls)

    def use_url(self, url: str) -> None:
        """Pin the current node."""
        if url in self._urls:
            self._current = self._urls.index(url)

    def _dead(self, url: str) -> bool:
        left = self._dead_until.get(url, 0.0) - time.monotonic()
        return left > 0

    @property
    def current_url(self) -> str:
        return self._urls[self._current]

    @property
    def client(self) -> httpx.AsyncClient:
        """Shared httpx client."""
        return self._client

    def _rotation(self):
        """Rotation starting at the last working server."""
        n = len(self._urls)
        order = [(self._current + i) % n for i in range(n)]
        alive = [index for index in order if not self._dead(self._urls[index])]
        chosen = alive or order
        if self._max_attempts is not None:
            chosen = chosen[: self._max_attempts]
        return chosen

    async def get_url(self, url: str, *, params: dict | None = None,
                      headers: dict | None = None, timeout: float | None = None) -> Any:
        """GET a full URL with no failover. Honors 429 cooldown."""
        waiting = self._waiting(url)
        if waiting:
            raise ChainError(f"GET {url}: the server asked us to wait another {waiting:.0f} s (429)")
        try:
            response = await self._client.get(
                url, params=params, headers=headers, timeout=self._limit(timeout))
            self._note_limit(url, response)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, httpx.StreamConsumed, ValueError) as err:
            raise ChainError(f"GET {url}: {type(err).__name__}: {err}") from err

    async def aclose(self) -> None:
        if self._own_client:
            await self._client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()


class JsonRpcTransport(_FailoverTransport):
    """JSON-RPC 2.0 transport."""

    def __init__(self, urls: Sequence[str], **kwargs) -> None:
        super().__init__(urls, **kwargs)
        self._ids = itertools.count(1)

    async def call(self, method: str, params: Sequence[Any] = (), *,
                   timeout: float | None = None) -> Any:
        """timeout=None uses the transport default."""
        payload = {"jsonrpc": "2.0", "method": method, "params": list(params), "id": next(self._ids)}
        failures = []
        for index in self._rotation():
            url = self._urls[index]
            waiting = self._waiting(url)
            if waiting:
                failures.append(f"{url}: waiting another {waiting:.0f} s after a 429")
                continue
            try:
                response = await self._post(url, payload, timeout)
                self._note_limit(url, response)
                if response.status_code != 200:
                    failures.append(f"{url}: HTTP {response.status_code}")
                    continue
                answer = response.json()
            except (httpx.HTTPError, httpx.StreamConsumed, ValueError) as err:
                failures.append(f"{url}: {type(err).__name__}: {err}")
                continue
            if not isinstance(answer, dict):
                failures.append(f"{url}: the response is not a JSON-RPC object")
                continue
            error = answer.get("error")
            if error is not None:
                if not isinstance(error, dict):
                    error = {"message": str(error)}
                text = f"{method}: {error.get('message')} (code {error.get('code')})"
                if error.get("code") in _SERVER_RPC_CODES or _SERVER_RPC_TEXT.search(str(error.get("message"))):
                    failures.append(f"{url}: {text}")
                    continue
                self._current = index
                raise RpcError(text)
            self._current = index
            return answer.get("result")
        raise NoAnswerError(f"{method}: no RPC answered — " + "; ".join(failures))

    async def _post(self, url: str, payload: dict, timeout: float | None) -> httpx.Response:
        return await self._client.post(url, json=payload, timeout=self._limit(timeout))


class RestTransport(_FailoverTransport):
    """REST transport. Response is JSON or text."""

    @staticmethod
    def _parse(response: httpx.Response) -> Any:
        if response.headers.get("content-type", "").startswith("application/json"):
            return response.json()
        return response.text

    async def _request(self, method: str, path: str, *, content: str | None = None,
                       not_found_ok: bool = False, timeout: float | None = None) -> Any:
        failures = []
        for index in self._rotation():
            url = self._urls[index] + path
            waiting = self._waiting(url)
            if waiting:
                failures.append(f"{url}: waiting another {waiting:.0f} s after a 429")
                continue
            try:
                response = await self._send(method, url, content, timeout)
            except (httpx.HTTPError, httpx.StreamConsumed) as err:
                failures.append(f"{url}: {type(err).__name__}: {err}")
                continue
            self._note_limit(url, response)
            if response.status_code in _RETRYABLE_STATUS:
                failures.append(f"{url}: HTTP {response.status_code}")
                continue
            self._current = index
            if response.status_code == 404 and not_found_ok:
                return None
            if response.status_code >= 400:
                raise ChainError(f"{method} {path}: HTTP {response.status_code}: {response.text.strip()}")
            return self._parse(response)
        raise NoAnswerError(f"{method} {path}: no server answered — " + "; ".join(failures))

    async def get(self, path: str, *, not_found_ok: bool = False,
                  timeout: float | None = None) -> Any:
        return await self._request("GET", path, not_found_ok=not_found_ok, timeout=timeout)

    async def post(self, path: str, body: str, *, timeout: float | None = None) -> Any:
        return await self._request("POST", path, content=body, timeout=timeout)

    async def post_bytes(self, path: str, body: bytes, *, timeout: float | None = None,
                         content_type: str = "application/octet-stream") -> bytes:
        """POST raw bytes, e.g. Monero /get_blocks.bin."""
        failures = []
        for index in self._rotation():
            url = self._urls[index] + path
            waiting = self._waiting(url)
            if waiting:
                self._say(f"transport: skip {url}, wait another {waiting:.0f}s after 429")
                failures.append(f"{url}: waiting another {waiting:.0f} s after a 429")
                continue
            if index != self._current:
                self._say(f"transport: switch node {self._urls[self._current]} → {self._urls[index]}")
            self._say(f"transport: POST {url}  bytes={len(body)}")
            try:
                response = await self._client.post(
                    url, content=body, headers={"Content-Type": content_type},
                    timeout=self._limit(timeout))
            except (httpx.HTTPError, httpx.StreamConsumed) as err:
                self._say(f"transport: {url} failed: {type(err).__name__}: {err}")
                failures.append(f"{url}: {type(err).__name__}: {err}")
                self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                continue
            self._note_limit(url, response)
            if response.status_code in _RETRYABLE_STATUS:
                self._say(f"transport: {url} HTTP {response.status_code}, try next node")
                failures.append(f"{url}: HTTP {response.status_code}")
                self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                continue
            if response.status_code >= 400:
                if self._failover_http_errors:
                    self._say(f"transport: {url} HTTP {response.status_code}, try next node")
                    failures.append(f"{url}: HTTP {response.status_code}")
                    self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                    continue
                raise ChainError(f"POST {path}: HTTP {response.status_code}: {response.text.strip()}")
            self._current = index
            self._dead_until.pop(self._urls[index], None)
            self._say(f"transport: {url} HTTP {response.status_code}, {len(response.content)} bytes")
            return response.content
        raise NoAnswerError(f"POST {path}: no server answered — " + "; ".join(failures[:8]))

    async def post_json_here(self, path: str, body: dict, *, timeout: float | None = None) -> Any:
        """POST to the current node only."""
        url = self.current_url + path
        self._say(f"transport: POST {url}")
        try:
            response = await self._send_json(url, body, timeout)
        except (httpx.HTTPError, httpx.StreamConsumed) as err:
            self._say(f"transport: {url} failed: {type(err).__name__}: {err}")
            self._dead_until[self.current_url] = time.monotonic() + DEAD_COOLDOWN
            raise NoAnswerError(f"POST {path}: {type(err).__name__}: {err}") from err
        self._note_limit(url, response)
        if response.status_code >= 400:
            raise ChainError(f"POST {path}: HTTP {response.status_code}: {response.text.strip()}")
        try:
            parsed = response.json()
        except ValueError as err:
            raise ChainError(f"POST {path}: the response is not JSON") from err
        self._say(f"transport: {url} HTTP {response.status_code}")
        return parsed

    async def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> Any:
        """POST JSON, e.g. TRON /wallet/getaccount."""
        failures = []
        for index in self._rotation():
            url = self._urls[index] + path
            waiting = self._waiting(url)
            if waiting:
                self._say(f"transport: skip {url}, wait another {waiting:.0f}s after 429")
                failures.append(f"{url}: waiting another {waiting:.0f} s after a 429")
                continue
            if index != self._current:
                self._say(f"transport: switch node {self._urls[self._current]} → {self._urls[index]}")
            self._say(f"transport: POST {url}")
            try:
                response = await self._send_json(url, body, timeout)
            except (httpx.HTTPError, httpx.StreamConsumed) as err:
                self._say(f"transport: {url} failed: {type(err).__name__}: {err}")
                failures.append(f"{url}: {type(err).__name__}: {err}")
                self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                continue
            self._note_limit(url, response)
            if response.status_code in _RETRYABLE_STATUS:
                self._say(f"transport: {url} HTTP {response.status_code}, try next node")
                failures.append(f"{url}: HTTP {response.status_code}")
                self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                continue
            if response.status_code >= 400:
                if self._failover_http_errors:
                    self._say(f"transport: {url} HTTP {response.status_code}, try next node")
                    failures.append(f"{url}: HTTP {response.status_code}")
                    self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                    continue
                raise ChainError(f"POST {path}: HTTP {response.status_code}: {response.text.strip()}")
            try:
                parsed = response.json()
            except ValueError as err:
                self._say(f"transport: {url} JSON error: {err}")
                failures.append(f"{url}: {type(err).__name__}: {err}")
                self._dead_until[self._urls[index]] = time.monotonic() + DEAD_COOLDOWN
                continue
            self._current = index
            self._dead_until.pop(self._urls[index], None)
            self._say(f"transport: {url} HTTP {response.status_code}")
            return parsed
        raise NoAnswerError(f"POST {path}: no server answered — " + "; ".join(failures[:8]))

    async def _send_json(self, url: str, body: dict, timeout: float | None) -> httpx.Response:
        return await self._client.post(url, json=body, timeout=self._limit(timeout))

    async def _send(self, method: str, url: str, content: str | None,
                    timeout: float | None) -> httpx.Response:
        return await self._client.request(method, url, content=content, timeout=self._limit(timeout))
