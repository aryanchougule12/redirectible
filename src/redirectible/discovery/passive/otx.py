"""AlienVault OTX passive source.

Reads the passive URL list OTX holds for the scope's domain, paging while OTX
reports ``has_next``, bounded by ``max_pages``. Off-scope URLs are dropped.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx

from ...engine.scope import ScopeView
from ._http import get_with_retry

_BASE = "https://otx.alienvault.com/api/v1/indicators/domain"


def _urls_and_next(payload: object) -> tuple[list[str], bool]:
    """Return (URLs, has_next) from one OTX url_list page."""
    if not isinstance(payload, dict):
        raise TypeError("OTX response was not a JSON object")
    entries = payload.get("url_list")
    urls: list[str] = []
    if isinstance(entries, list):
        for item in entries:
            if isinstance(item, dict):
                value = item.get("url")
                if isinstance(value, str) and value:
                    urls.append(value)
    return urls, bool(payload.get("has_next"))


@dataclass
class OtxSource:
    """Passive URL discovery via AlienVault OTX."""

    client: httpx.AsyncClient
    key: str = "otx"
    page_size: int = 500
    max_pages: int = 5
    retries: int = 3
    base_delay: float = 0.5

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        domain = scope.query_domain
        for page in range(1, self.max_pages + 1):
            params = {"limit": str(self.page_size), "page": str(page)}
            response = await get_with_retry(
                self.client,
                f"{_BASE}/{domain}/url_list",
                params=params,
                retries=self.retries,
                base_delay=self.base_delay,
            )
            found, has_next = _urls_and_next(response.json())
            for candidate in found:
                if scope.allows(candidate):
                    yield candidate
            if not has_next:
                return
