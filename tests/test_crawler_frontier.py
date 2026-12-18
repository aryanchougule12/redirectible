"""Regression tests for the continuous asynchronous crawler frontier."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from redirectible.detect import ProbeResponse
from redirectible.discovery.active import CrawlSource, JsMineSource, SitemapSource
from redirectible.engine.scope import Scope


@dataclass
class _VariableLatencyFetcher:
    """Serve a small graph with one slow branch and record page timings."""

    pages: dict[str, str]
    slow_delay: float = 0.20
    fast_delay: float = 0.02
    child_delay: float = 0.01
    robots_requests: int = 0
    page_started: dict[str, float] = field(default_factory=dict)
    page_finished: dict[str, float] = field(default_factory=dict)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        path = urlsplit(url).path or "/"
        if path == "/robots.txt":
            self.robots_requests += 1
            return ProbeResponse(status_code=200, headers={}, text="")

        self.page_started[path] = time.perf_counter()
        delay = {
            "/slow": self.slow_delay,
            "/fast": self.fast_delay,
            "/child": self.child_delay,
        }.get(path, 0.0)
        if delay:
            await asyncio.sleep(delay)
        self.page_finished[path] = time.perf_counter()
        return ProbeResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            text=self.pages.get(path, ""),
        )


async def test_fast_branch_expands_before_slow_sibling_finishes() -> None:
    """A completed branch should feed the frontier without a depth-level barrier."""
    fetcher = _VariableLatencyFetcher(
        pages={
            "/": '<a href="/slow">slow</a><a href="/fast">fast</a>',
            "/slow": "<html></html>",
            "/fast": '<a href="/child">child</a>',
            "/child": "<html></html>",
        }
    )
    source = CrawlSource(
        fetcher,
        start_url="https://frontier.test/",
        concurrency=2,
    )

    discovered = [url async for url in source.urls(Scope.resolve("frontier.test"))]
    paths = {urlsplit(url).path for url in discovered}

    assert paths == {"/", "/slow", "/fast", "/child"}
    assert fetcher.page_started["/child"] < fetcher.page_finished["/slow"]
    # Concurrent same-origin candidates share one in-flight robots lookup.
    assert fetcher.robots_requests == 1


@dataclass
class _CountingFetcher:
    """Serve many leaves and count requests by path."""

    pages: dict[str, str]
    counts: dict[str, int] = field(default_factory=dict)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        path = urlsplit(url).path or "/"
        self.counts[path] = self.counts.get(path, 0) + 1
        if path == "/robots.txt":
            return ProbeResponse(status_code=200, headers={}, text="")
        return ProbeResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            text=self.pages.get(path, ""),
        )


async def test_frontier_respects_url_budget_and_fetches_each_page_once() -> None:
    leaves = [f"/page-{index}" for index in range(40)]
    root = "".join(f'<a href="{path}">page</a>' for path in leaves)
    fetcher = _CountingFetcher({"/": root, **{path: "" for path in leaves}})
    source = CrawlSource(
        fetcher,
        start_url="https://budget.test/",
        max_urls=13,
        concurrency=6,
    )

    discovered = [url async for url in source.urls(Scope.resolve("budget.test"))]

    assert len(discovered) == 13
    assert len(set(discovered)) == 13
    assert fetcher.counts["/robots.txt"] == 1
    assert all(fetcher.counts[urlsplit(url).path] == 1 for url in discovered)



@dataclass
class _ConcurrentSitemapFetcher:
    """Serve an index with independent child sitemaps and track overlap."""

    child_count: int = 6
    active_children: int = 0
    max_active_children: int = 0

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        path = urlsplit(url).path
        if path == "/robots.txt":
            return ProbeResponse(
                status_code=200,
                headers={},
                text="Sitemap: https://sitemap-speed.test/index.xml",
            )
        if path == "/index.xml":
            children = "".join(
                f"<sitemap><loc>https://sitemap-speed.test/part-{index}.xml</loc></sitemap>"
                for index in range(self.child_count)
            )
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "application/xml"},
                text=f"<sitemapindex>{children}</sitemapindex>",
            )
        if path == "/sitemap.xml":
            return ProbeResponse(status_code=404, headers={}, text="")
        if path.startswith("/part-"):
            self.active_children += 1
            self.max_active_children = max(
                self.max_active_children, self.active_children
            )
            await asyncio.sleep(0.04)
            self.active_children -= 1
            index = path.removeprefix("/part-").removesuffix(".xml")
            page = f"https://sitemap-speed.test/article/{index}"
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "application/xml"},
                text=f"<urlset><url><loc>{page}</loc></url></urlset>",
            )
        return ProbeResponse(status_code=404, headers={}, text="")


async def test_sitemap_index_fetches_child_sitemaps_concurrently() -> None:
    fetcher = _ConcurrentSitemapFetcher()
    source = SitemapSource(
        fetcher,
        start_url="https://sitemap-speed.test/",
        max_urls=100,
        concurrency=3,
    )

    discovered = [url async for url in source.urls(Scope.resolve("sitemap-speed.test"))]

    assert len(discovered) == fetcher.child_count
    assert fetcher.max_active_children > 1


@dataclass
class _ConcurrentJsFetcher:
    """Serve multiple external scripts and track concurrent downloads."""

    script_count: int = 6
    active_scripts: int = 0
    max_active_scripts: int = 0

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        path = urlsplit(url).path
        if path == "/":
            scripts = "".join(
                f'<script src="/script-{index}.js"></script>'
                for index in range(self.script_count)
            )
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text=scripts,
            )
        if path.startswith("/script-"):
            self.active_scripts += 1
            self.max_active_scripts = max(self.max_active_scripts, self.active_scripts)
            await asyncio.sleep(0.04)
            self.active_scripts -= 1
            index = path.removeprefix("/script-").removesuffix(".js")
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "application/javascript"},
                text=f"location.href='/from-script/{index}';",
            )
        return ProbeResponse(status_code=404, headers={}, text="")


async def test_js_miner_fetches_external_scripts_concurrently() -> None:
    fetcher = _ConcurrentJsFetcher()
    source = JsMineSource(
        fetcher,
        start_url="https://js-speed.test/",
        concurrency=3,
    )

    discovered = [url async for url in source.urls(Scope.resolve("js-speed.test"))]

    assert len(discovered) == fetcher.script_count
    assert fetcher.max_active_scripts > 1
