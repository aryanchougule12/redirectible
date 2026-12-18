"""Regression tests for the continuous asynchronous crawler frontier."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from redirectible.detect import ProbeResponse
from redirectible.discovery.active import CrawlSource
from redirectible.engine.probe import Fetcher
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
