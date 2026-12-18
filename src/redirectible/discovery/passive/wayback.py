"""Wayback Machine CDX passive source.

Queries ``web.archive.org/cdx/search/cdx`` for every archived URL under the
scope's domain, collapsed by urlkey. Uses the CDX ``resumeKey`` paging scheme,
bounded by ``max_pages``. Off-scope URLs are dropped before being yielded.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx

from ...engine.scope import ScopeView
from ._http import get_with_retry

_CDX_URL = "http://web.archive.org/cdx/search/cdx"


def _parse_page(payload: object) -> tuple[list[str], str | None]:
    """Return (urls, resume_key) from one CDX JSON page.

    The CDX JSON is a list of single-field rows: a ``["original"]`` header,
    then one row per URL. With ``showResumeKey=true`` an empty row ``[]`` is
    followed by a one-row resume key when more results remain.
    """
    if not isinstance(payload, list):
        raise TypeError("Wayback CDX response was not a JSON array")
    urls: list[str] = []
    resume_key: str | None = None
    saw_blank = False
    for index, row in enumerate(payload):
        if index == 0 and row == ["original"]:
            continue
        if not isinstance(row, list) or not row:
            saw_blank = True  # the blank separator before a resume key
            continue
        cell = row[0]
        if not isinstance(cell, str):
            continue
        if saw_blank:
            resume_key = cell  # the row after the blank is the resume key
            break
        urls.append(cell)
    return urls, resume_key


@dataclass
class WaybackSource:
    """Passive URL discovery via the Wayback Machine CDX API."""

    client: httpx.AsyncClient
    key: str = "w"
    page_size: int = 10_000
    max_pages: int = 5
    retries: int = 3
    base_delay: float = 0.5

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        domain = scope.query_domain
        url_match = f"*.{domain}/*" if scope.subdomains_in_scope else f"{domain}/*"
        resume_key: str | None = None
        for _page in range(self.max_pages):
            params = {
                "url": url_match,
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": str(self.page_size),
                "showResumeKey": "true",
            }
            if resume_key is not None:
                params["resumeKey"] = resume_key
            response = await get_with_retry(
                self.client,
                _CDX_URL,
                params=params,
                retries=self.retries,
                base_delay=self.base_delay,
            )
            found, resume_key = _parse_page(response.json())
            for candidate in found:
                if scope.allows(candidate):
                    yield candidate
            if resume_key is None:
                return
