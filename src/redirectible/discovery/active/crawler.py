"""Scope-locked breadth-first crawler.

Starts at the target, fetches through the shared :class:`~redirectible.engine.probe.Fetcher`
(so discovery and scanning share one rate limiter and one scope gate), extracts
links, and follows same-scope links recursively until the frontier is empty or a
safety bound stops it. robots.txt is honoured: a disallowed path is never
fetched. Off-scope links are dropped before enqueue, so the crawler never
reaches a host outside the lock.

**Exhaustive by default.** The crawl runs until the link frontier is exhausted,
so a vulnerable endpoint reachable only several hops deep is still found. Three
independent safety bounds keep it from running forever: ``max_urls`` (default
20000), an optional ``max_depth`` ceiling, and the shared per-host rate limit
that governs every fetch.

**Optional headless rendering.** With ``render=True`` each page is also rendered
in a real browser (:mod:`.render`) so links a single-page app writes only after
its JavaScript runs are discovered too. If no browser is available the crawler
degrades to a static crawl (``render_degraded`` is set) rather than failing.
Rendered links are resolved and scope-filtered exactly like static ones.
"""

from __future__ import annotations

from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from urllib.parse import urljoin
from urllib.robotparser import RobotFileParser

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import Scope
from ._html import extract_links
from .render import PageRenderer, render_links

_USER_AGENT = "redirectible"

#: Default URL cap -- a safety bound, not a target. An exhaustive crawl of a
#: real host stops here long before it stops on an empty frontier.
DEFAULT_MAX_URLS = 20000


@dataclass
class CrawlSource:
    """Active URL discovery by crawling the target host, scope-locked.

    ``max_depth`` is an optional hop ceiling (``None`` = unbounded, the default:
    recurse until the frontier empties or ``max_urls`` is hit). ``render`` turns
    on headless rendering; ``renderer`` is the injected render function (the real
    Playwright one by default) so tests can drive the headless path offline.
    """

    fetcher: Fetcher
    key: str = "crawl"
    max_urls: int = DEFAULT_MAX_URLS
    max_depth: int | None = None
    start_url: str | None = None
    render: bool = False
    renderer: PageRenderer | None = None
    #: Set True once if rendering was requested but no browser was available, so
    #: the caller can report that the crawl fell back to static.
    render_degraded: bool = field(default=False, init=False)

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

    async def _rendered_links(self, url: str) -> list[str]:
        """Rendered-DOM links for *url*; empty on any unavailability.

        A ``None`` from the renderer means no browser is available: record the
        degrade once and stop asking, so the rest of the crawl runs statically
        without one failed render per page.
        """
        renderer = self.renderer or render_links
        links = await renderer(url)
        if links is None:
            self.render_degraded = True
            self.render = False  # don't retry a browser we already know is absent
            return []
        return links

    async def urls(self, scope: Scope) -> AsyncIterator[str]:
        start = self._start(scope)
        origin = urljoin(start, "/")
        robots = await self._robots(origin)
        seen: set[str] = set()
        # (url, depth) FIFO frontier. Dedup is by the shared ``seen`` set, so a
        # cycle (A->B->A) is visited once and can never loop.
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
            if self.max_depth is not None and depth >= self.max_depth:
                continue
            try:
                response = await self.fetcher.fetch(url)
            except ProbeError:
                continue
            raw_links = extract_links(response.text)
            if self.render:
                raw_links = raw_links + await self._rendered_links(url)
            for raw in raw_links:
                target = urljoin(url, raw)
                if target not in seen and scope.allows(target):
                    queue.append((target, depth + 1))
