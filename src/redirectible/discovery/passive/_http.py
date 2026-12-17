"""Polite HTTP for passive archive providers: bounded timeouts, retry with jitter.

Passive sources live on hosts this sandbox cannot reach (web.archive.org,
index.commoncrawl.org, urlscan.io, otx.alienvault.com), so in tests this module
is exercised through ``respx`` mocks and recorded fixtures. The retry policy is
real and is covered by a test that serves 503 then 200.
"""

from __future__ import annotations

import asyncio
import random

import httpx

from ..url_source import SourceError

# Status codes worth retrying: rate-limit and transient server errors.
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


async def get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, str] | None = None,
    retries: int = 3,
    base_delay: float = 0.5,
    timeout: float = 20.0,
) -> httpx.Response:
    """GET ``url`` with up to ``retries`` extra attempts on transient failure.

    Backoff is exponential with full jitter (``random.uniform(0, delay)``) so
    parallel sources do not thunder. Raises :class:`SourceError` once attempts
    are exhausted, or on the first non-retryable 4xx.
    """
    attempt = 0
    while True:
        try:
            response = await client.get(url, params=params, timeout=timeout)
        except httpx.TransportError as exc:
            if attempt >= retries:
                raise SourceError(f"GET {url} failed after {attempt + 1} tries: {exc}") from exc
        else:
            if response.status_code < 400:
                return response
            if response.status_code not in _RETRYABLE_STATUS or attempt >= retries:
                raise SourceError(f"GET {url} returned HTTP {response.status_code}")
        # Retry path: back off with full jitter, then try again.
        delay = base_delay * (2**attempt)
        await asyncio.sleep(random.uniform(0.0, delay))  # noqa: S311 (jitter, not crypto)
        attempt += 1
