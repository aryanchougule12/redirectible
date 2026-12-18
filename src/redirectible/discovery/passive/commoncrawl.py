"""Common Crawl index passive source.

Resolves the newest crawl's CDX endpoint from ``collinfo.json``, then pages the
index for every captured URL under the scope's domain. Each index page is
newline-delimited JSON (one object per line). Off-scope URLs are dropped.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx

from ...engine.scope import ScopeView
from ._http import get_with_retry

_COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"


def _newest_cdx_api(payload: object) -> str:
    """The newest crawl's ``cdx-api`` endpoint (collinfo lists newest first)."""
    if not isinstance(payload, list) or not payload:
        raise TypeError("Common Crawl collinfo was not a non-empty JSON array")
    first = payload[0]
    if not isinstance(first, dict):
        raise TypeError("Common Crawl collinfo entry was not an object")
    api = first.get("cdx-api")
    if not isinstance(api, str) or not api:
        raise TypeError("Common Crawl collinfo entry had no cdx-api URL")
    return api


def _urls_from_ndjson(text: str) -> list[str]:
    """Pull the ``url`` field from each NDJSON line, skipping blanks and junk."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record: object = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            value = record.get("url")
            if isinstance(value, str) and value:
                out.append(value)
    return out


@dataclass
class CommonCrawlSource:
    """Passive URL discovery via the Common Crawl index."""

    client: httpx.AsyncClient
    key: str = "cc"
    page_size: int = 1_000
    max_pages: int = 5
    retries: int = 3
    base_delay: float = 0.5

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        domain = scope.query_domain
        url_match = f"*.{domain}/*" if scope.subdomains_in_scope else f"{domain}/*"
        collinfo = await get_with_retry(
            self.client,
            _COLLINFO_URL,
            retries=self.retries,
            base_delay=self.base_delay,
        )
        cdx_api = _newest_cdx_api(collinfo.json())
        for page in range(self.max_pages):
            params = {
                "url": url_match,
                "output": "json",
                "page": str(page),
                "pageSize": str(self.page_size),
            }
            response = await get_with_retry(
                self.client,
                cdx_api,
                params=params,
                retries=self.retries,
                base_delay=self.base_delay,
            )
            found = _urls_from_ndjson(response.text)
            for candidate in found:
                if scope.allows(candidate):
                    yield candidate
            if len(found) < self.page_size:
                return  # short page => last page
