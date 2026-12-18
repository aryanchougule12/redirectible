"""Async probing: fetch a URL and return a transport-neutral response.

Two fetchers implement one :class:`Fetcher` protocol so the same engine runs
offline against the Step 3 lab/canary and online against a real target:

* :class:`AsgiFetcher` drives an ASGI app directly (no socket), capturing raw
  header *bytes*. This is essential for the lab: its payloads produce malformed
  ``Location`` values (``https:%2f%2f...``, ``https:\\evil``) that httpx's URL
  parser refuses to represent, so httpx cannot be used to read them.
* :class:`HttpxFetcher` wraps ``httpx.AsyncClient(follow_redirects=False)`` for
  the canary and for live, well-formed targets.

:class:`ProbeScheduler` adds bounded concurrency, a per-host politeness
interval, and retry-with-jitter on *transport* errors only (never on a real
HTTP response, which is a valid observation).
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

import httpx

from ..detect import ProbeResponse


class ProbeError(Exception):
    """A probe could not be completed."""


class TransportProbeError(ProbeError):
    """A transport-level failure (connect/read/timeout) -- safe to retry."""


class Fetcher(Protocol):
    """Fetch one URL without following redirects.

    ``method`` and ``body`` default to a plain ``GET`` with no body, so every
    existing caller is unchanged; non-query injections (POST form/JSON bodies,
    HEAD) set them. ``body`` is the raw request body; the caller supplies a
    matching ``Content-Type`` in ``headers``.
    """

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse: ...


@dataclass
class AsgiFetcher:
    """Drive an ASGI app in-process, reading raw header bytes.

    Routing is by path, so the authority of *url* is ignored (every request
    reaches ``app``); this matches how httpx's own ASGI transport behaves and
    lets one fetcher serve a single app. Use one fetcher per app.
    """

    app: object
    base_authority: str = "probe.local"

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        parts = urlsplit(url)
        path = parts.path or "/"
        raw_path = path.encode("utf-8", "surrogateescape")
        query = parts.query.encode("utf-8", "surrogateescape")
        header_pairs = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in (headers or {}).items()
        ]
        scope: dict[str, object] = {
            "type": "http",
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "raw_path": raw_path,
            "query_string": query,
            "headers": header_pairs,
            "scheme": parts.scheme or "http",
            "server": (parts.hostname or self.base_authority, parts.port or 80),
            "client": ("127.0.0.1", 54321),
            "asgi": {"version": "3.0", "spec_version": "2.3"},
        }
        status = 0
        out_headers: list[tuple[bytes, bytes]] = []
        response_body = bytearray()
        request_body = body or b""
        body_sent = False

        async def receive() -> dict[str, object]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": request_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: Mapping[str, object]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])  # type: ignore[call-overload]
                out_headers.extend(message.get("headers", []))  # type: ignore[arg-type]
            elif message["type"] == "http.response.body":
                response_body.extend(message.get("body", b""))  # type: ignore[arg-type]

        await self.app(scope, receive, send)  # type: ignore[operator]
        decoded = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in out_headers}
        return ProbeResponse(
            status_code=status,
            headers=decoded,
            text=response_body.decode("utf-8", "replace"),
            request_headers={
                key.lower(): value for key, value in (headers or {}).items()
            },
        )


@dataclass
class HttpxFetcher:
    """Fetch via an ``httpx.AsyncClient`` that must not follow redirects."""

    client: httpx.AsyncClient

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        try:
            response = await self.client.request(
                method.upper(), url, headers=dict(headers or {}), content=body
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:  # pragma: no cover - network path
            # Any httpx failure -- transport (connect/TLS/timeout/protocol) or a
            # malformed URL (httpx.InvalidURL is not an HTTPError subclass) --
            # becomes a retriable TransportProbeError the scheduler + scanner
            # then handle. Non-httpx exceptions are real bugs and propagate.
            raise TransportProbeError(str(exc)) from exc
        return ProbeResponse(
            status_code=response.status_code,
            headers={k.lower(): v for k, v in response.headers.items()},
            text=response.text,
            request_headers={
                key.lower(): value for key, value in response.request.headers.items()
            },
        )


@dataclass
class ProbeConfig:
    """Concurrency and politeness settings for a scan."""

    concurrency: int = 8
    #: Minimum seconds between two requests to the same host (polite default).
    per_host_interval: float = 0.2
    max_retries: int = 2
    base_backoff: float = 0.1
    jitter: float = 0.1


@dataclass
class ProbeScheduler:
    """Apply concurrency, per-host rate limiting and retry to a fetcher."""

    fetcher: Fetcher
    config: ProbeConfig = field(default_factory=ProbeConfig)

    def __post_init__(self) -> None:
        self._sem = asyncio.Semaphore(self.config.concurrency)
        self._host_locks: dict[str, asyncio.Lock] = {}
        self._host_next: dict[str, float] = {}

    def _lock_for(self, host: str) -> asyncio.Lock:
        lock = self._host_locks.get(host)
        if lock is None:
            lock = asyncio.Lock()
            self._host_locks[host] = lock
        return lock

    async def _respect_rate(self, host: str) -> None:
        if self.config.per_host_interval <= 0:
            return
        async with self._lock_for(host):
            loop = asyncio.get_event_loop()
            now = loop.time()
            earliest = self._host_next.get(host, 0.0)
            wait = earliest - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = loop.time()
            self._host_next[host] = now + self.config.per_host_interval

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        host = urlsplit(url).hostname or ""
        attempt = 0
        async with self._sem:
            while True:
                await self._respect_rate(host)
                try:
                    return await self.fetcher.fetch(url, headers, method=method, body=body)
                except TransportProbeError:
                    if attempt >= self.config.max_retries:
                        raise
                    backoff = self.config.base_backoff * (2**attempt)
                    backoff += random.uniform(0, self.config.jitter)
                    await asyncio.sleep(backoff)
                    attempt += 1
