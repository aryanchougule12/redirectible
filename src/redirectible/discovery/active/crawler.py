"""Scope-locked breadth-first crawler.

Starts at the target, fetches through the shared :class:`~redirectible.engine.probe.Fetcher`
(so discovery and scanning share one rate limiter and one scope gate), extracts
links, and follows only same-scope links up to ``depth`` and ``max_urls``.
robots.txt is honoured: a disallowed path is never fetched. Off-scope links are
dropped before enqueue, so the crawler never reaches a host outside the lock.
"""

from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass
from urllib.parse import urljoin
from urllib.robotparser import RobotFileParser

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import Scope
from ._html import extract_links

_USER_AGENT = "redirectible"


@dataclass
class CrawlSource:
    """Active URL discovery by crawling the target host, scope-locked."""

    fetcher: Fetcher
    key: str = "crawl"
    depth: int = 2
    max_urls: int = 500
    start_url: str | None = None

    def _start(self, scope: Scope) -> str:
        return self.start_url or f"https://{scope.query_domain}/"

    async def _robots(self, origin: str) -> RobotFileParser | None:
        parser = RobotFileParser()
        try:
            response = await self.fetcher.fetch(urljoin(origin, "/robots.txt"))
        except ProbeError:
            return None
        if response.status_code >= 400:
            return None
        parser.parse(response.text.splitlines())
        return parser

    async def urls(self, scope: Scope) -> AsyncIterator[str]:
        start = self._start(scope)
        origin = urljoin(start, "/")
        robots = await self._robots(origin)
        seen: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        while queue and len(seen) < self.max_urls:
            url, depth = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            # Respect robots: a disallowed URL is neither crawled nor emitted.
            if robots is not None and not robots.can_fetch(_USER_AGENT, url):
                continue
            yield url
            if depth >= self.depth:
                continue
            try:
                response = await self.fetcher.fetch(url)
            except ProbeError:
                continue
            for raw in extract_links(response.text):
                target = urljoin(url, raw)
                if target not in seen and scope.allows(target):
                    queue.append((target, depth + 1))
