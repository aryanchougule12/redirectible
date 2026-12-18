"""Sitemap + robots.txt passive-on-host source.

Reads ``/robots.txt`` for ``Sitemap:`` directives, then parses each sitemap
(default ``/sitemap.xml``), recursing into sitemap indexes up to a bound. Only
in-scope ``<loc>`` URLs are yielded. Fetches go through the shared scope-locked
fetcher, so an off-scope sitemap URL is dropped before any fetch.
"""

from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass
from urllib.parse import urljoin
from xml.etree import ElementTree as ET

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView


def _local(tag: str) -> str:
    """Strip an XML namespace: ``{...}loc`` -> ``loc``."""
    return tag.rsplit("}", 1)[-1].lower()


def _parse_sitemap(text: str) -> tuple[list[str], list[str]]:
    """Return (page URLs, child sitemap URLs) from one sitemap document."""
    try:
        root = ET.fromstring(text)  # noqa: S314 - lab/first-party XML, not untrusted at rest
    except ET.ParseError:
        return [], []
    root_kind = _local(root.tag)
    locs: list[str] = []
    for loc in root.iter():
        if _local(loc.tag) == "loc" and loc.text:
            locs.append(loc.text.strip())
    if root_kind == "sitemapindex":
        return [], locs
    return locs, []


def _sitemap_directives(robots_text: str) -> list[str]:
    out: list[str] = []
    for line in robots_text.splitlines():
        if ":" in line:
            field, _, value = line.partition(":")
            if field.strip().lower() == "sitemap" and value.strip():
                out.append(value.strip())
    return out


@dataclass
class SitemapSource:
    """Active URL discovery from robots.txt + sitemap.xml."""

    fetcher: Fetcher
    key: str = "sitemap"
    max_sitemaps: int = 20
    max_urls: int = 5_000
    start_url: str | None = None

    def _origin(self, scope: ScopeView) -> str:
        return urljoin(self.start_url or f"https://{scope.query_domain}/", "/")

    async def _fetch_text(self, url: str) -> str | None:
        try:
            response = await self.fetcher.fetch(url)
        except ProbeError:
            return None
        if response.status_code >= 400:
            return None
        return response.text

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        origin = self._origin(scope)
        queue: deque[str] = deque()
        queued: set[str] = set()

        def enqueue(sitemap_url: str) -> None:
            if sitemap_url not in queued and scope.allows(sitemap_url):
                queued.add(sitemap_url)
                queue.append(sitemap_url)

        robots_text = await self._fetch_text(urljoin(origin, "/robots.txt"))
        if robots_text is not None:
            for directive in _sitemap_directives(robots_text):
                enqueue(directive)
        enqueue(urljoin(origin, "/sitemap.xml"))

        emitted = 0
        processed = 0
        seen_pages: set[str] = set()
        while queue and processed < self.max_sitemaps and emitted < self.max_urls:
            sitemap_url = queue.popleft()
            processed += 1
            text = await self._fetch_text(sitemap_url)
            if text is None:
                continue
            pages, children = _parse_sitemap(text)
            for child in children:
                enqueue(child)
            for page in pages:
                if page in seen_pages:
                    continue
                seen_pages.add(page)
                if scope.allows(page):
                    emitted += 1
                    yield page
                    if emitted >= self.max_urls:
                        return
