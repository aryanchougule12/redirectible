"""Scope-locked breadth-first crawler with bounded, policy-aware discovery."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView
from ._html import extract_json_links, extract_navigation_links
from .render import PageRenderer, RequestPolicy, render_links

_USER_AGENT = "redirectible/0.1"
_ACCEPT = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1"
DEFAULT_MAX_URLS = 20000
DEFAULT_MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_MAX_LINKS_PER_PAGE = 1000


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
    """Active URL discovery by BFS, with a single scope/rate-limited fetch path.

    The URL cap is reserved when an URL is enqueued, not when a later BFS level
    is admitted. This bounds the frontier as well as the number of pages visited.
    Static resource references are classified separately and are not followed as
    HTML pages. Each origin gets its own cached robots policy.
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
        self, url: str, cache: dict[str, RobotFileParser]
    ) -> RobotFileParser:
        origin = _origin(url)
        policy = cache.get(origin)
        if policy is None:
            policy = await self._robots(origin)
            cache[origin] = policy
        return policy

    async def _request_allowed(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, RobotFileParser],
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
        robots_cache: dict[str, RobotFileParser],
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
        self, url: str, scope: ScopeView, robots_cache: dict[str, RobotFileParser]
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

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        if not scope.allows(start):
            return

        robots_cache: dict[str, RobotFileParser] = {}
        scheduled: set[str] = {start}
        offscope_seen: set[str] = set()
        level: list[tuple[str, int]] = [(start, 0)]

        while level:
            admitted: list[tuple[str, int]] = []
            # Robots are looked up per origin before a page is yielded or fetched.
            for url, depth in level:
                if not scope.allows(url):
                    continue
                policy = await self._robots_for(url, robots_cache)
                if policy.can_fetch(_USER_AGENT, url):
                    admitted.append((url, depth))

            # Yield each robots-allowed in-scope page once to the downstream hunt.
            for url, _depth in admitted:
                yield url

            fetchable = [
                url for url, depth in admitted
                if self.max_depth is None or depth < self.max_depth
            ]
            depth_of = dict(admitted)
            next_level: list[tuple[str, int]] = []
            queued_next: set[str] = set()

            for index in range(0, len(fetchable), self.concurrency):
                chunk = fetchable[index : index + self.concurrency]
                results = await asyncio.gather(
                    *(self._page_links(url, scope, robots_cache) for url in chunk)
                )
                for source_url, raw_links in zip(chunk, results, strict=True):
                    next_depth = depth_of[source_url] + 1
                    for raw in raw_links:
                        resolved = normalize_url(urljoin(source_url, raw))
                        if resolved is None:
                            continue
                        if not scope.allows(resolved):
                            if self.on_offscope is not None and resolved not in offscope_seen:
                                offscope_seen.add(resolved)
                                self.on_offscope(resolved, source_url)
                            continue

                        if resolved in scheduled or resolved in queued_next:
                            continue
                        # Reserve the URL budget at enqueue time so a page with a
                        # huge link set cannot create an unbounded next-level list.
                        if len(scheduled) >= self.max_urls:
                            break
                        scheduled.add(resolved)
                        queued_next.add(resolved)
                        next_level.append((resolved, next_depth))
                    if len(scheduled) >= self.max_urls:
                        break
            level = next_level
