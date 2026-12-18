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
from ._html import (
    extract_json_links,
    extract_navigation_references,
    extract_resource_references,
)
from .render import PageRenderer, render_links

_USER_AGENT = "redirectible/0.1"
_ACCEPT = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1"
DEFAULT_MAX_URLS = 20000
DEFAULT_MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_MAX_LINKS_PER_PAGE = 1000
DEFAULT_MAX_REFERENCES = 100_000


@dataclass(frozen=True)
class CrawlEvent:
    """Read-only crawler lifecycle telemetry for the live dashboard.

    Reference events describe links found in a parent page, including links
    refused by scope or robots. Crawl events describe whether a referenced URL
    was eligible, fetched, expanded, or stopped. Emitting an event never grants
    permission to fetch the URL.
    """

    kind: str
    url: str
    depth: int
    parent_url: str | None = None
    scope_status: str = "in_scope"
    crawl_status: str = "queued"
    reason: str = ""
    http_status: int | None = None
    content_type: str = ""
    links_found: int = 0
    reference_type: str = "navigation"


@dataclass(frozen=True)
class _PageLinks:
    """References extracted from a page, separated by crawl eligibility."""

    navigation: list[tuple[str, str]]
    resources: list[tuple[str, str]]


# A None page result means authorization completed and the URL is ready to emit.
_CrawlTaskResult = tuple[str, int, str | None, bool, _PageLinks | None]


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
    uneven response times while retaining each candidate's BFS depth.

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
    max_references: int = DEFAULT_MAX_REFERENCES
    on_event: Callable[[CrawlEvent], None] | None = None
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
        if self.max_references < 1:
            raise ValueError("max_references must be at least 1")

    def _start(self, scope: ScopeView) -> str:
        raw = self.start_url or f"https://{scope.query_domain}/"
        normalized = normalize_url(raw)
        if normalized is None:
            raise ValueError(f"crawl start URL must be a valid HTTP(S) URL: {raw!r}")
        return normalized

    @staticmethod
    def _headers() -> dict[str, str]:
        return {"User-Agent": _USER_AGENT, "Accept": _ACCEPT}

    def _emit(self, event: CrawlEvent) -> None:
        """Publish bounded, read-only crawl telemetry when a consumer is attached."""
        if self.on_event is not None:
            self.on_event(event)

    async def _robots(self, origin: str) -> tuple[RobotFileParser, str]:
        """Fetch one robots policy and retain why it permits or denies crawling.

        404/410 mean no robots resource is published and therefore allow crawling.
        401/403 deny all. Network errors, redirects and other unsuccessful
        statuses fail closed; the reason is surfaced to the dashboard.
        """
        try:
            response = await self.fetcher.fetch(
                urljoin(origin, "/robots.txt"), headers=self._headers()
            )
        except ProbeError:
            return _deny_all_robots(), "robots_unavailable_fail_closed"

        if response.status_code in {404, 410}:
            return _allow_all_robots(), "robots_not_published"
        if response.status_code in {401, 403}:
            return _deny_all_robots(), "robots_forbidden"
        if not 200 <= response.status_code < 300:
            return _deny_all_robots(), "robots_unavailable_fail_closed"

        parser = RobotFileParser()
        parser.parse(response.text.splitlines())
        return parser, "robots_policy"

    async def _robots_for(
        self,
        url: str,
        cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> tuple[RobotFileParser, str]:
        """Return one shared robots lookup task per origin."""
        origin = _origin(url)
        task = cache.get(origin)
        if task is None:
            task = asyncio.create_task(self._robots(origin))
            cache[origin] = task
        return await task

    async def _request_decision(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> tuple[bool, str]:
        normalized = normalize_url(url)
        if normalized is None:
            return False, "invalid_url"
        if not scope.allows(normalized):
            return False, "outside_configured_scope"
        policy, policy_reason = await self._robots_for(normalized, robots_cache)
        if not policy.can_fetch(_USER_AGENT, normalized):
            if policy_reason == "robots_unavailable_fail_closed":
                return False, policy_reason
            return False, "robots_disallow"
        return True, policy_reason

    async def _request_allowed(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> bool:
        allowed, _reason = await self._request_decision(url, scope, robots_cache)
        return allowed

    async def _rendered_links(
        self,
        url: str,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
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
        depth: int,
        parent_url: str | None,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> _PageLinks:
        """Fetch one authorized page and report navigation and resource references."""
        self._emit(
            CrawlEvent(
                kind="crawl",
                url=url,
                depth=depth,
                parent_url=parent_url,
                crawl_status="fetching",
            )
        )
        try:
            response = await self.fetcher.fetch(url, headers=self._headers())
        except ProbeError as exc:
            self._emit(
                CrawlEvent(
                    kind="crawl",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    crawl_status="fetch_failed",
                    reason=f"transport_error: {exc}",
                )
            )
            return _PageLinks(navigation=[], resources=[])

        response_headers = {key.lower(): value for key, value in response.headers.items()}
        content_type = response_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        location = response_headers.get("location")
        if 300 <= response.status_code < 400:
            navigation = [(location, "redirect_location")] if location else []
            self._emit(
                CrawlEvent(
                    kind="crawl",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    crawl_status="redirect_response" if navigation else "redirect_without_location",
                    reason="location_header" if navigation else "missing_location_header",
                    http_status=response.status_code,
                    content_type=content_type,
                    links_found=len(navigation),
                )
            )
            return _PageLinks(navigation=navigation, resources=[])
        if not 200 <= response.status_code < 300 or response.status_code == 204:
            self._emit(
                CrawlEvent(
                    kind="crawl",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    crawl_status="http_error",
                    reason=f"http_{response.status_code}",
                    http_status=response.status_code,
                    content_type=content_type,
                )
            )
            return _PageLinks(navigation=[], resources=[])

        body = response.text
        if len(body.encode("utf-8", "replace")) > self.max_response_bytes:
            self._emit(
                CrawlEvent(
                    kind="crawl",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    crawl_status="response_too_large",
                    reason="max_response_bytes_exceeded",
                    http_status=response.status_code,
                    content_type=content_type,
                )
            )
            return _PageLinks(navigation=[], resources=[])

        resources: list[tuple[str, str]] = []
        if content_type in {"application/json", "text/json"} or content_type.endswith("+json"):
            navigation = [
                (link, "json_reference")
                for link in extract_json_links(body, max_links=self.max_links_per_page)
            ]
        elif content_type in {"text/html", "application/xhtml+xml"}:
            navigation = extract_navigation_references(
                body, max_links=self.max_links_per_page
            )
            resources = extract_resource_references(
                body, max_links=self.max_links_per_page
            )
        elif not content_type:
            sample = body.lstrip()[:64].lower()
            if sample.startswith("<"):
                navigation = extract_navigation_references(
                    body, max_links=self.max_links_per_page
                )
                resources = extract_resource_references(
                    body, max_links=self.max_links_per_page
                )
            elif sample.startswith(("{", "[")):
                navigation = [
                    (link, "json_reference")
                    for link in extract_json_links(body, max_links=self.max_links_per_page)
                ]
            else:
                navigation = []
        else:
            self._emit(
                CrawlEvent(
                    kind="crawl",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    crawl_status="unsupported_content_type",
                    reason="response_not_html_or_json",
                    http_status=response.status_code,
                    content_type=content_type,
                )
            )
            return _PageLinks(navigation=[], resources=[])

        if self.render:
            navigation.extend(
                (link, "rendered_navigation")
                for link in await self._rendered_links(url, scope, robots_cache)
            )
        navigation = navigation[: self.max_links_per_page]
        resources = resources[: self.max_links_per_page]
        links_found = len(navigation) + len(resources)
        self._emit(
            CrawlEvent(
                kind="crawl",
                url=url,
                depth=depth,
                parent_url=parent_url,
                crawl_status="expanded" if links_found else "expanded_no_links",
                reason="" if links_found else "no_references_found",
                http_status=response.status_code,
                content_type=content_type,
                links_found=links_found,
            )
        )
        return _PageLinks(navigation=navigation, resources=resources)

    async def _authorize_candidate(
        self,
        url: str,
        depth: int,
        parent_url: str | None,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> _CrawlTaskResult:
        allowed, reason = await self._request_decision(url, scope, robots_cache)
        self._emit(
            CrawlEvent(
                kind="crawl",
                url=url,
                depth=depth,
                parent_url=parent_url,
                crawl_status="robots_allowed" if allowed else "robots_blocked",
                reason=reason,
            )
        )
        return (url, depth, parent_url, allowed, None)

    async def _expand_candidate(
        self,
        url: str,
        depth: int,
        parent_url: str | None,
        scope: ScopeView,
        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]],
    ) -> _CrawlTaskResult:
        links = await self._page_links(url, depth, parent_url, scope, robots_cache)
        return (url, depth, parent_url, True, links)

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        if not scope.allows(start):
            return

        robots_cache: dict[str, asyncio.Task[tuple[RobotFileParser, str]]] = {}
        scheduled: set[str] = {start}
        offscope_seen: set[str] = set()
        emitted_edges: set[tuple[str | None, str]] = set()
        frontier: deque[tuple[str, int, str | None]] = deque([(start, 0, None)])
        active: set[asyncio.Task[_CrawlTaskResult]] = set()
        reference_count = 0
        reference_limit_reported = False

        def record_reference(
            url: str,
            parent_url: str | None,
            depth: int,
            *,
            scope_status: str,
            crawl_status: str,
            reason: str = "",
            reference_type: str = "navigation",
        ) -> None:
            nonlocal reference_count, reference_limit_reported
            edge = (parent_url, url)
            if edge in emitted_edges:
                return
            emitted_edges.add(edge)
            if reference_count >= self.max_references:
                if not reference_limit_reported:
                    reference_limit_reported = True
                    self._emit(
                        CrawlEvent(
                            kind="crawl",
                            url=url,
                            depth=depth,
                            parent_url=parent_url,
                            crawl_status="reference_limit",
                            reason=f"max_references={self.max_references}",
                        )
                    )
                return
            reference_count += 1
            self._emit(
                CrawlEvent(
                    kind="reference",
                    url=url,
                    depth=depth,
                    parent_url=parent_url,
                    scope_status=scope_status,
                    crawl_status=crawl_status,
                    reason=reason,
                    reference_type=reference_type,
                )
            )

        record_reference(
            start,
            None,
            0,
            scope_status="in_scope",
            crawl_status="queued",
            reason="crawl_seed",
        )

        try:
            while frontier or active:
                # Keep the worker pool continuously full. New links are appended
                # immediately when an individual parent finishes.
                while frontier and len(active) < self.concurrency:
                    url, depth, parent_url = frontier.popleft()
                    active.add(
                        asyncio.create_task(
                            self._authorize_candidate(
                                url, depth, parent_url, scope, robots_cache
                            )
                        )
                    )

                if not active:
                    break

                done, active = await asyncio.wait(
                    active, return_when=asyncio.FIRST_COMPLETED
                )
                completed = sorted(
                    (task.result() for task in done),
                    key=lambda result: (result[1], result[0], result[4] is not None),
                )

                for url, depth, parent_url, allowed, raw_links in completed:
                    if not allowed:
                        continue

                    if raw_links is None:
                        # Emit after scope + robots checks, before page expansion,
                        # so downstream candidate classification can start early.
                        yield url
                        # max_depth is the deepest page to fetch and expand. Links
                        # one hop beyond it are recorded below as terminal references,
                        # but are never scheduled or fetched.
                        active.add(
                            asyncio.create_task(
                                self._expand_candidate(
                                    url, depth, parent_url, scope, robots_cache
                                )
                            )
                        )
                        continue

                    next_depth = depth + 1
                    # Record static resources separately. They remain visible as
                    # references but do not consume the page-crawl URL budget.
                    for raw, reference_type in raw_links.resources:
                        resolved = normalize_url(urljoin(url, raw))
                        if resolved is None:
                            continue
                        in_scope = scope.allows(resolved)
                        record_reference(
                            resolved,
                            url,
                            next_depth,
                            scope_status="in_scope" if in_scope else "out_of_scope",
                            crawl_status="resource_not_crawled",
                            reason=(
                                "static_resource_not_crawled_by_default"
                                if in_scope
                                else "outside_configured_scope"
                            ),
                            reference_type=reference_type,
                        )

                    for raw, reference_type in raw_links.navigation:
                        resolved = normalize_url(urljoin(url, raw))
                        if resolved is None:
                            continue

                        if not scope.allows(resolved):
                            record_reference(
                                resolved,
                                url,
                                next_depth,
                                scope_status="out_of_scope",
                                crawl_status="not_crawled",
                                reason="outside_configured_scope",
                                reference_type=reference_type,
                            )
                            if self.on_offscope is not None and resolved not in offscope_seen:
                                offscope_seen.add(resolved)
                                self.on_offscope(resolved, url)
                            continue

                        if resolved in scheduled:
                            record_reference(
                                resolved,
                                url,
                                next_depth,
                                scope_status="in_scope",
                                crawl_status="already_scheduled",
                                reason="duplicate_url",
                                reference_type=reference_type,
                            )
                            continue

                        if self.max_depth is not None and next_depth > self.max_depth:
                            record_reference(
                                resolved,
                                url,
                                next_depth,
                                scope_status="in_scope",
                                crawl_status="depth_limit",
                                reason="max_depth_reached",
                                reference_type=reference_type,
                            )
                            continue

                        # The URL cap limits crawl scheduling, not reference
                        # visibility. Continue recording links as budget-limited.
                        if len(scheduled) >= self.max_urls:
                            record_reference(
                                resolved,
                                url,
                                next_depth,
                                scope_status="in_scope",
                                crawl_status="url_limit",
                                reason="max_urls_reached",
                                reference_type=reference_type,
                            )
                            continue

                        scheduled.add(resolved)
                        record_reference(
                            resolved,
                            url,
                            next_depth,
                            scope_status="in_scope",
                            crawl_status="queued",
                            reference_type=reference_type,
                        )
                        frontier.append((resolved, next_depth, url))
        finally:
            # A downstream consumer may stop early. Do not leave crawler tasks running.
            pending = list(active)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
