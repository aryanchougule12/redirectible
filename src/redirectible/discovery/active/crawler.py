"""Scope-locked asynchronous crawler with a continuous bounded frontier."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView
from ._html import extract_json_links, extract_navigation_links
from .render import PageRenderer, render_links

_USER_AGENT = "redirectible/0.1"
_ACCEPT = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1"
DEFAULT_MAX_URLS = 20000
DEFAULT_MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_MAX_LINKS_PER_PAGE = 1000

# A None link list means the URL passed authorization and is ready to be emitted;
# a list (possibly empty) means its page expansion has completed.
_CrawlTaskResult = tuple[str, int, bool, list[str] | None]


def normalize_url(url: str) -> str | None:
    """Return a safe canonical HTTP(S) URL identity, or None for invalid input.

    Fragments, host/scheme casing and explicit default ports do not identify a
    different HTTP resource. Query strings are intentionally preserved byte for
    byte because their order, duplicates and values can be application-significant.
    URLs containing user information are rejected rather than replaying embedded
    credentials during discovery.
    """
    try:
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username is not None or parts.password is not None:
            return None
        hostname = parts.hostname.rstrip(".").lower()
        if not hostname:
            return None
        if ":" not in hostname:
            hostname = hostname.encode("idna").decode("ascii")
        port = parts.port
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        authority_host = f"[{hostname}]" if ":" in hostname else hostname
        netloc = authority_host if port is None else f"{authority_host}:{port}"
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, parts.query, ""))
    except (UnicodeError, ValueError):
        return None


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _deny_all_robots() -> RobotFileParser:
    parser = RobotFileParser()
    parser.parse(["User-agent: *", "Disallow: /"])
    return parser


def _allow_all_robots() -> RobotFileParser:
    parser = RobotFileParser()
    parser.parse([])
    return parser


@dataclass
class CrawlSource:
    """Active URL discovery by continuous, bounded breadth-first expansion.

    The frontier is fed as soon as an individual page completes, rather than
    waiting for every URL at a depth level to finish. At most ``concurrency``
    authorization/fetch tasks are active. This keeps workers busy on sites with
    uneven response times while preserving FIFO breadth-first discovery order.

    URL budget is reserved at enqueue time. Static resource references remain
    outside the HTML-page frontier. Each origin's robots policy is fetched once
    and shared by concurrent candidates.
    """

    fetcher: Fetcher
    key: str = "crawl"
    max_urls: int = DEFAULT_MAX_URLS
    max_depth: int | None = None
    concurrency: int = 8
    start_url: str | None = None
    render: bool = False
    renderer: PageRenderer | None = None
    on_offscope: Callable[[str, str], None] | None = None
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_links_per_page: int = DEFAULT_MAX_LINKS_PER_PAGE
    render_degraded: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if self.max_urls < 1:
            raise ValueError("max_urls must be at least 1")
        if self.max_depth is not None and self.max_depth < 0:
            raise ValueError("max_depth must be non-negative or None")
        if self.concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if self.max_response_bytes < 1:
            raise ValueError("max_response_bytes must be at least 1")
        if self.max_links_per_page < 1:
            raise ValueError("max_links_per_page must be at least 1")

    def _start(self, scope: ScopeView) -> str:
        raw = self.start_url or f"https://{scope.query_domain}/"
        normalized = normalize_url(raw)
        if normalized is None:
            raise ValueError(f"crawl start URL must be a valid HTTP(S) URL: {raw!r}")
        return normalized

    @staticmethod
    def _headers() -> dict[str, str]:
        return {"User-Agent": _USER_AGENT, "Accept": _ACCEPT}

    async def _robots(self, origin: str) -> RobotFileParser:
        """Fetch a robots policy; uncertain failures deny crawling for this origin.

        404/410 mean no robots resource is published and therefore allow crawling.
        401/403 deny all. Network errors, redirects and other unsuccessful
        statuses fail closed to avoid silently bypassing an unknown policy.
        """
        try:
            response = await self.fetcher.fetch(
                urljoin(origin, "/robots.txt"), headers=self._headers()
            )
        except ProbeError:
            return _deny_all_robots()

        if response.status_code in {404, 410}:
            return _allow_all_robots()
        if response.status_code in {401, 403}:
            return _deny_all_robots()
        if not 200 <= response.status_code < 300:
            return _deny_all_robots()

        parser = RobotFileParser()
        parser.parse(response.text.splitlines())
        return parser

    async def _robots_for(
        self,
        url: str,
        cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> RobotFileParser:
        """Return one shared robots lookup task per origin.

        Creating the task before the first await prevents concurrent workers
        from issuing duplicate robots.txt requests for the same origin.
        """
        origin = _origin(url)
        task = cache.get(origin)
        if task is None:
            task = asyncio.create_task(self._robots(origin))
            cache[origin] = task
        return await task

    async def _request_allowed(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> bool:
        normalized = normalize_url(url)
        if normalized is None or not scope.allows(normalized):
            return False
        policy = await self._robots_for(normalized, robots_cache)
        return policy.can_fetch(_USER_AGENT, normalized)

    async def _rendered_links(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> list[str]:
        renderer = self.renderer or render_links

        async def request_policy(candidate: str) -> bool:
            return await self._request_allowed(candidate, scope, robots_cache)

        links = await renderer(url, scope, request_policy)
        if links is None:
            self.render_degraded = True
            self.render = False
            return []
        return links

    async def _page_links(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> list[str]:
        """Fetch one page and return redirect destinations or parsed page links."""
        try:
            response = await self.fetcher.fetch(url, headers=self._headers())
        except ProbeError:
            return []

        response_headers = {key.lower(): value for key, value in response.headers.items()}
        location = response_headers.get("location")
        if 300 <= response.status_code < 400:
            return [location] if location else []
        if not 200 <= response.status_code < 300 or response.status_code == 204:
            return []

        body = response.text
        if len(body.encode("utf-8", "replace")) > self.max_response_bytes:
            return []

        content_type = response_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type in {"application/json", "text/json"} or content_type.endswith("+json"):
            raw_links = extract_json_links(body, max_links=self.max_links_per_page)
        elif content_type in {"text/html", "application/xhtml+xml"}:
            raw_links = extract_navigation_links(body, max_links=self.max_links_per_page)
        elif not content_type:
            sample = body.lstrip()[:64].lower()
            if sample.startswith("<"):
                raw_links = extract_navigation_links(body, max_links=self.max_links_per_page)
            elif sample.startswith(("{", "[")):
                raw_links = extract_json_links(body, max_links=self.max_links_per_page)
            else:
                raw_links = []
        else:
            raw_links = []

        if self.render:
            raw_links.extend(await self._rendered_links(url, scope, robots_cache))
        return raw_links[: self.max_links_per_page]

    async def _authorize_candidate(
        self,
        url: str,
        depth: int,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> _CrawlTaskResult:
        allowed = await self._request_allowed(url, scope, robots_cache)
        return (url, depth, allowed, None)

    async def _expand_candidate(
        self,
        url: str,
        depth: int,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[RobotFileParser]],
    ) -> _CrawlTaskResult:
        links = await self._page_links(url, scope, robots_cache)
        return (url, depth, True, links)

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        if not scope.allows(start):
            return

        robots_cache: dict[str, asyncio.Task[RobotFileParser]] = {}
        scheduled: set[str] = {start}
        offscope_seen: set[str] = set()
        frontier: deque[tuple[str, int]] = deque([(start, 0)])
        active: set[asyncio.Task[_CrawlTaskResult]] = set()

        try:
            while frontier or active:
                # Keep the worker pool continuously full. New links are appended
                # immediately when their parent finishes, not after a full BFS
                # level barrier.
                while frontier and len(active) < self.concurrency:
                    url, depth = frontier.popleft()
                    active.add(
                        asyncio.create_task(
                            self._authorize_candidate(url, depth, scope, robots_cache)
                        )
                    )

                if not active:
                    break

                done, active = await asyncio.wait(
                    active, return_when=asyncio.FIRST_COMPLETED
                )
                completed = sorted(
                    (task.result() for task in done),
                    key=lambda result: (result[1], result[0], result[3] is not None),
                )

                for url, depth, allowed, raw_links in completed:
                    if not allowed:
                        continue

                    if raw_links is None:
                        # Emit after scope + robots checks, before page expansion,
                        # so downstream streaming consumers can work immediately.
                        yield url
                        if self.max_depth is None or depth < self.max_depth:
                            active.add(
                                asyncio.create_task(
                                    self._expand_candidate(
                                        url, depth, scope, robots_cache
                                    )
                                )
                            )
                        continue

                    next_depth = depth + 1
                    for raw in raw_links:
                        resolved = normalize_url(urljoin(url, raw))
                        if resolved is None:
                            continue
                        if not scope.allows(resolved):
                            if self.on_offscope is not None and resolved not in offscope_seen:
                                offscope_seen.add(resolved)
                                self.on_offscope(resolved, url)
                            continue

                        if resolved in scheduled:
                            continue
                        # Reserve the URL budget at enqueue time so a page with a
                        # huge link set cannot create an unbounded frontier.
                        if len(scheduled) >= self.max_urls:
                            break
                        scheduled.add(resolved)
                        frontier.append((resolved, next_depth))
        finally:
            # A downstream consumer may stop early (for example, scanner
            # backpressure or cancellation). Do not leave crawler tasks running.
            pending = list(active)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
