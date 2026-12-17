"""Shared primitives for the streaming hunt pipeline.

Parallelising the hunt is a performance change, not a behaviour change, and it
must stay as polite as the batch hunt. Two primitives, each a *single* instance
shared across every stage, are what make that true:

* :class:`HostRateLimiter` -- one per-host token bucket. The same instance is
  injected into the discovery fetcher and the scan fetcher (via
  :class:`RateLimitedFetcher`), so a crawler and the probes it feeds draw from
  one budget per host. There is never a second limiter racing the first: the
  :class:`~redirectible.engine.probe.ProbeScheduler`'s own per-host interval is
  switched off in the streaming path and unified into this bucket.
* :class:`SeenSet` -- one live dedup set shared across stages, so a URL found by
  two sources (or two URLs that differ only in values or ids) is tested once.

**Single-event-loop assumption.** The whole pipeline runs on one asyncio event
loop. Between ``await`` points nothing else runs, so :class:`SeenSet` guards its
state with a plain ``set`` and no lock. :class:`HostRateLimiter` *does* take a
per-host lock, because its token accounting spans an ``await asyncio.sleep`` and
concurrent callers to the same host must serialise to share the budget.
"""

from __future__ import annotations

import asyncio
from collections.abc import Hashable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..detect import ProbeResponse
from .probe import Fetcher


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


class HostRateLimiter:
    """A per-host token bucket: at most *rate* requests/second, *burst* at once.

    ``acquire(host)`` blocks until a token is available for that host and then
    consumes it. One instance shared between discovery and scanning caps the
    *aggregate* request rate to each host, no matter how many coroutines call it.
    ``rate <= 0`` disables limiting (``acquire`` returns at once).
    """

    def __init__(self, rate: float, burst: float | None = None) -> None:
        self.rate = rate
        # Default burst = one second's worth (at least one), so a fresh host can
        # start immediately but a sustained stream settles to ``rate``.
        self.burst = burst if burst is not None else max(1.0, rate)
        self._tokens: dict[str, float] = {}
        self._last: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, host: str) -> asyncio.Lock:
        lock = self._locks.get(host)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[host] = lock
        return lock

    async def acquire(self, host: str) -> None:
        if self.rate <= 0:
            return
        async with self._lock_for(host):
            loop = asyncio.get_event_loop()
            while True:
                now = loop.time()
                last = self._last.get(host, now)
                accrued = self._tokens.get(host, self.burst) + (now - last) * self.rate
                tokens = min(self.burst, accrued)
                if tokens >= 1.0:
                    self._tokens[host] = tokens - 1.0
                    self._last[host] = now
                    return
                # Not enough yet: record what we have and sleep for exactly the
                # time one token needs, then re-check (the loop re-accrues).
                self._tokens[host] = tokens
                self._last[host] = now
                await asyncio.sleep((1.0 - tokens) / self.rate)


@dataclass
class RateLimitedFetcher:
    """Wrap any :class:`Fetcher` so each fetch first spends a per-host token.

    Wrapping (rather than baking the limit into one fetcher) is what lets the
    discovery sources and the scanner share *one* limiter: both are handed the
    same wrapped fetcher.
    """

    inner: Fetcher
    limiter: HostRateLimiter

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        await self.limiter.acquire(_host_of(url))
        return await self.inner.fetch(url, headers, method=method, body=body)


@dataclass
class SeenSet:
    """A live, shared dedup set. ``first_time(key)`` is add-and-report-if-new.

    Keyed on whatever the caller passes, so one instance serves every stage: the
    scope stage keys on the exact URL (collapse the same URL from two sources),
    the filter stage keys on the template+param candidate identity (collapse
    near-duplicate URLs). Idempotent: a repeated key always reports ``False``.
    """

    _seen: set[Hashable] = field(default_factory=set)

    def first_time(self, key: Hashable) -> bool:
        """Record *key*; return ``True`` the first time it is seen, else ``False``."""
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def seen(self, key: Hashable) -> bool:
        return key in self._seen

    def __len__(self) -> int:
        return len(self._seen)
