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

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin
from urllib.robotparser import RobotFileParser

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView
from ._html import extract_links
from .render import PageRenderer, render_links

_USER_AGENT = "redirectible"

#: Default URL cap -- a safety bound, not a target. An exhaustive crawl of a
#: real host stops here long before it stops on an empty frontier.
DEFAULT_MAX_URLS = 20000


@dataclass
class CrawlSource:
    """Active URL discovery by crawling the target host, scope-locked.

    ``max_depth`` is an optional hop ceiling (``None`` = unbounded: recurse until
    the frontier empties or ``max_urls`` is hit). ``concurrency`` is how many
    page fetches may be in flight at once; it only removes the self-imposed
    serial stall, never raises the rate -- every fetch still goes through the
    shared fetcher, so its per-host rate limiter stays the global req/s ceiling.
    ``render`` turns on headless rendering; ``renderer`` is the injected render
    function (the real Playwright one by default) so tests can drive the
    headless path offline.

    ``on_offscope`` (args: ``referenced_url``, ``source_url``) is called once per
    distinct **off-scope** URL the crawl sees referenced. Off-scope URLs are
    **never fetched** -- they are surfaced to the caller (display-only) and
    nothing more. Left ``None``, off-scope references are silently ignored, so
    the CLI/batch crawl is unchanged.
    """

    fetcher: Fetcher
    key: str = "crawl"
    max_urls: int = DEFAULT_MAX_URLS
    max_depth: int | None = None
    concurrency: int = 8
    start_url: str | None = None
    render: bool = False
    renderer: PageRenderer | None = None
    #: Called with (referenced_url, source_url) once per distinct off-scope URL.
    on_offscope: Callable[[str, str], None] | None = None
    #: Set True once if rendering was requested but no browser was available, so
    #: the caller can report that the crawl fell back to static.
    render_degraded: bool = field(default=False, init=False)

    def _start(self, scope: ScopeView) -> str:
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

    async def _page_links(self, url: str) -> list[str]:
        """Fetch *url* and return its raw links; ``[]`` on any fetch error.

        A :class:`ProbeError` on one page skips just that page -- it never kills
        the crawl, so one bad link cannot stop discovery. Rendered-DOM links are
        appended when rendering is on and a browser is present.
        """
        try:
            response = await self.fetcher.fetch(url)
        except ProbeError:
            return []
        raw_links = extract_links(response.text)
        if self.render:
            raw_links = raw_links + await self._rendered_links(url)
        return raw_links

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        origin = urljoin(start, "/")
        robots = await self._robots(origin)
        seen: set[str] = set()
        # Distinct off-scope URLs already surfaced this crawl, so a tracker or
        # CDN referenced from a thousand pages is reported once, not a thousand
        # times. Never fetched -- display-only.
        offscope_seen: set[str] = set()
        # Breadth-first by depth level. Within a level, up to ``concurrency``
        # page fetches run at once; across levels dedup is by the shared ``seen``
        # set, so a cycle (A->B->A) is visited once and can never loop. Parallel
        # discovery makes the ORDER of URLs nondeterministic, but the SET is the
        # same as a serial crawl of the same pages.
        level: list[tuple[str, int]] = [(start, 0)]
        while level and len(seen) < self.max_urls:
            # Admit this level: dedup, honour the global ``max_urls`` cap, and
            # drop robots-disallowed URLs (counted as seen but never emitted or
            # fetched -- identical to the old serial crawl). seen is mutated here
            # on the generator's own frame, before any await, so the cap and the
            # at-most-once guarantee hold with no race.
            admitted: list[tuple[str, int]] = []
            for url, depth in level:
                if len(seen) >= self.max_urls:
                    break
                if url in seen:
                    continue
                seen.add(url)
                if robots is not None and not robots.can_fetch(_USER_AGENT, url):
                    continue
                admitted.append((url, depth))

            # Yield every admitted URL (each exactly once) before fetching, so the
            # scanner can work on them while their pages are fetched for the next
            # level.
            for url, _ in admitted:
                yield url

            # Expand only within the depth ceiling. Fetch in chunks of
            # ``concurrency`` so no more than that many requests are ever in
            # flight; the shared fetcher's rate limiter is still the ceiling.
            fetchable = [
                url for url, depth in admitted
                if self.max_depth is None or depth < self.max_depth
            ]
            depth_of = dict(admitted)
            next_level: list[tuple[str, int]] = []
            queued_next: set[str] = set()
            for i in range(0, len(fetchable), self.concurrency):
                chunk = fetchable[i : i + self.concurrency]
                results = await asyncio.gather(*(self._page_links(u) for u in chunk))
                for url, raw_links in zip(chunk, results, strict=True):
                    base_depth = depth_of[url]
                    for raw in raw_links:
                        target = urljoin(url, raw)
                        if scope.allows(target):
                            # In scope: crawl it (reading the live scope, so a
                            # just-promoted host is followed on this very level).
                            if target in seen or target in queued_next:
                                continue
                            queued_next.add(target)
                            next_level.append((target, base_depth + 1))
                        elif self.on_offscope is not None and target not in offscope_seen:
                            # Off scope: surface it, once, and NEVER fetch it.
                            offscope_seen.add(target)
                            self.on_offscope(target, url)
            level = next_level
