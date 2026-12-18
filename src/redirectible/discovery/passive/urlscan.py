"""urlscan.io passive source.

Queries the urlscan search API for scans of the scope's domain and yields each
scanned page URL. Pages with ``search_after`` (urlscan's cursor), bounded by
``max_pages``. urlscan's ``domain:`` matches subdomains too, so the scope gate
does the final narrowing when subdomains are not in scope.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx

from ...engine.scope import ScopeView
from ._http import get_with_retry

_SEARCH_URL = "https://urlscan.io/api/v1/search/"


def _page_urls_and_cursor(payload: object) -> tuple[list[str], str | None]:
    """Return (page URLs, next search_after cursor) from one search response."""
    if not isinstance(payload, dict):
        raise TypeError("urlscan response was not a JSON object")
    results = payload.get("results")
    if not isinstance(results, list):
        return [], None
    urls: list[str] = []
    cursor: str | None = None
    for item in results:
        if not isinstance(item, dict):
            continue
        page = item.get("page")
        if isinstance(page, dict):
            value = page.get("url")
            if isinstance(value, str) and value:
                urls.append(value)
        sort = item.get("sort")
        if isinstance(sort, list) and sort:
            cursor = ",".join(str(part) for part in sort)
    has_more = payload.get("has_more")
    return urls, cursor if has_more else None


@dataclass
class UrlScanSource:
    """Passive URL discovery via urlscan.io search."""

    client: httpx.AsyncClient
    key: str = "urlscan"
    page_size: int = 100
    max_pages: int = 5
    retries: int = 3
    base_delay: float = 0.5

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        domain = scope.query_domain
        cursor: str | None = None
        for _page in range(self.max_pages):
            params = {"q": f"domain:{domain}", "size": str(self.page_size)}
            if cursor is not None:
                params["search_after"] = cursor
            response = await get_with_retry(
                self.client,
                _SEARCH_URL,
                params=params,
                retries=self.retries,
                base_delay=self.base_delay,
            )
            found, cursor = _page_urls_and_cursor(response.json())
            for candidate in found:
                if scope.allows(candidate):
                    yield candidate
            if cursor is None:
                return
