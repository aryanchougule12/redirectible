"""Concurrent sitemap + robots.txt URL discovery.

Reads robots.txt for Sitemap: directives, then follows sitemap documents and
indexes with bounded concurrency. Each sitemap and each emitted page URL is
scope-checked before use; a shared scope-locked fetcher remains the final guard.
"""

from __future__ import annotations

import asyncio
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
        root = ET.fromstring(text)  # noqa: S314 - XML is only parsed as data, never executed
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
    """Active URL discovery from robots.txt and sitemap documents."""

    fetcher: Fetcher
    key: str = "sitemap"
    max_sitemaps: int = 100
    max_urls: int = 20_000
    start_url: str | None = None
    concurrency: int = 8

    def __post_init__(self) -> None:
        if self.max_sitemaps < 1:
            raise ValueError("max_sitemaps must be at least 1")
        if self.max_urls < 1:
            raise ValueError("max_urls must be at least 1")
        if self.concurrency < 1:
            raise ValueError("concurrency must be at least 1")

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

    async def _fetch_sitemap(
        self, sitemap_url: str
    ) -> tuple[str, list[str], list[str]]:
        text = await self._fetch_text(sitemap_url)
        if text is None:
            return sitemap_url, [], []
        pages, children = _parse_sitemap(text)
        return sitemap_url, pages, children

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        origin = self._origin(scope)
        queue: deque[str] = deque()
        scheduled_sitemaps: set[str] = set()

        def enqueue(sitemap_url: str) -> None:
            if (
                len(scheduled_sitemaps) < self.max_sitemaps
                and sitemap_url not in scheduled_sitemaps
                and scope.allows(sitemap_url)
            ):
                scheduled_sitemaps.add(sitemap_url)
                queue.append(sitemap_url)

        robots_text = await self._fetch_text(urljoin(origin, "/robots.txt"))
        if robots_text is not None:
            for directive in _sitemap_directives(robots_text):
                enqueue(directive)
        enqueue(urljoin(origin, "/sitemap.xml"))

        emitted = 0
        seen_pages: set[str] = set()
        active: set[asyncio.Task[tuple[str, list[str], list[str]]]] = set()
        try:
            while queue or active:
                while queue and len(active) < self.concurrency:
                    sitemap_url = queue.popleft()
                    active.add(asyncio.create_task(self._fetch_sitemap(sitemap_url)))

                if not active:
                    break

                done, active = await asyncio.wait(
                    active, return_when=asyncio.FIRST_COMPLETED
                )
                results = sorted((task.result() for task in done), key=lambda item: item[0])
                for _sitemap_url, pages, children in results:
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
        finally:
            pending = list(active)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
