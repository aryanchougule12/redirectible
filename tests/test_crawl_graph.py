from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from redirectible.detect import ProbeResponse
from redirectible.differential.origin import Origin
from redirectible.discovery.active._html import (
    extract_navigation_references,
    extract_resource_references,
)
from redirectible.discovery.active.crawler import CrawlEvent, CrawlSource
from redirectible.discovery.filter import qualifying_params
from redirectible.engine.finding import Finding
from redirectible.engine.pipeline import Stat, run_hunt_stream
from redirectible.engine.scope import Scope, ScopedFetcher


@dataclass
class _GraphFetcher:
    """Small deterministic site with a robots-blocked session host."""

    pages: dict[str, str] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.requests.append(url)
        parts = urlsplit(url)
        if parts.path == "/robots.txt":
            if parts.hostname == "session.example.com":
                return ProbeResponse(
                    status_code=200,
                    headers={"content-type": "text/plain"},
                    text="User-agent: *\nDisallow: /\n",
                )
            return ProbeResponse(status_code=404, headers={}, text="")
        text = self.pages.get(f"{parts.hostname}{parts.path}", "")
        return ProbeResponse(
            status_code=200,
            headers={"content-type": "text/html"},
            text=text,
        )


def test_html_extraction_preserves_navigation_and_resource_provenance() -> None:
    html = (
        '<a href="https://session.example.com/session?action=register'
        '&amp;ptrt=https%3A%2F%2Fwww.example.com%2F">Register</a>'
        '<img src="https://cdn.example.com/logo.png">'
        '<script src="https://static.example.com/app.js"></script>'
    )

    navigation = extract_navigation_references(html)
    resources = extract_resource_references(html)

    assert navigation == [
        (
            "https://session.example.com/session?action=register"
            "&ptrt=https%3A%2F%2Fwww.example.com%2F",
            "anchor",
        )
    ]
    assert [name for name, _priority in qualifying_params(navigation[0][0])] == ["ptrt"]
    assert ("https://cdn.example.com/logo.png", "image_src") in resources
    assert ("https://static.example.com/app.js", "script_src") in resources


async def test_reference_is_recorded_even_when_robots_blocks_the_child() -> None:
    root = "https://www.example.com/"
    session = (
        "https://session.example.com/session?action=register"
        "&ptrt=https%3A%2F%2Fwww.example.com%2F"
    )
    fetcher = _GraphFetcher(
        pages={
            "www.example.com/": (
                '<a href="' + session + '">Register</a>'
                '<img src="https://cdn.example.com/logo.png">'
            )
        }
    )
    events: list[CrawlEvent] = []
    source = CrawlSource(
        fetcher,
        start_url=root,
        max_urls=20,
        max_depth=3,
        on_event=events.append,
    )

    yielded = [url async for url in source.urls(Scope.resolve(root, include_subdomains=True))]

    assert yielded == [root]
    session_reference = next(
        event
        for event in events
        if event.kind == "reference" and event.url == session
    )
    assert session_reference.parent_url == root
    assert session_reference.depth == 1
    assert session_reference.reference_type == "anchor"
    assert session_reference.scope_status == "in_scope"

    robots_block = next(
        event
        for event in events
        if event.kind == "crawl" and event.url == session
    )
    assert robots_block.crawl_status == "robots_blocked"
    assert robots_block.reason == "robots_disallow"

    # The session destination itself must never be fetched; only its robots file is read.
    assert session not in fetcher.requests
    assert "https://session.example.com/robots.txt" in fetcher.requests

    resource_reference = next(
        event
        for event in events
        if event.kind == "reference" and event.url == "https://cdn.example.com/logo.png"
    )
    assert resource_reference.reference_type == "image_src"
    assert resource_reference.crawl_status == "resource_not_crawled"


async def test_max_depth_fetches_boundary_page_and_marks_children_terminal() -> None:
    root = "https://www.example.com/"
    depth_one = "https://www.example.com/one"
    depth_two = "https://www.example.com/two"
    fetcher = _GraphFetcher(
        pages={
            "www.example.com/": '<a href="/one">one</a>',
            "www.example.com/one": '<a href="/two">two</a>',
        }
    )
    events: list[CrawlEvent] = []
    source = CrawlSource(
        fetcher,
        start_url=root,
        max_urls=20,
        max_depth=1,
        on_event=events.append,
    )

    yielded = [url async for url in source.urls(Scope.resolve(root))]

    assert yielded == [root, depth_one]
    assert depth_one in fetcher.requests
    assert depth_two not in fetcher.requests
    stop = next(
        event
        for event in events
        if event.kind == "reference"
        and event.url == depth_two
        and event.crawl_status == "depth_limit"
    )
    assert stop.depth == 2
    assert stop.reason == "max_depth_reached"


async def test_reference_visibility_is_not_cut_off_by_crawl_url_budget() -> None:
    root = "https://www.example.com/"
    first = "https://www.example.com/first"
    second = "https://www.example.com/second"
    fetcher = _GraphFetcher(
        pages={
            "www.example.com/": '<a href="/first">first</a><a href="/second">second</a>'
        }
    )
    events: list[CrawlEvent] = []
    source = CrawlSource(
        fetcher,
        start_url=root,
        max_urls=2,
        max_depth=1,
        on_event=events.append,
    )

    yielded = [url async for url in source.urls(Scope.resolve(root))]

    assert yielded == [root, first]
    assert any(event.kind == "reference" and event.url == first for event in events)
    limited = next(
        event
        for event in events
        if event.kind == "reference" and event.url == second
    )
    assert limited.crawl_status == "url_limit"
    assert limited.reason == "max_urls_reached"



def test_websocket_frame_keeps_reference_provenance() -> None:
    from redirectible.engine.pipeline import Stat
    from redirectible.web import stat_frame

    frame = stat_frame(
        Stat(
            kind="reference",
            source="crawl",
            url="https://session.example.com/session?action=register",
            depth=1,
            parent_url="https://www.example.com/",
            scope_status="in_scope",
            crawl_status="queued",
            reference_type="anchor",
        )
    )

    assert frame["type"] == "reference"
    assert frame["depth"] == 1
    assert frame["parent_url"] == "https://www.example.com/"
    assert frame["scope_status"] == "in_scope"
    assert frame["crawl_status"] == "queued"
    assert frame["reference_type"] == "anchor"


@dataclass
class _NoopScanner:
    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        return []


async def test_robots_blocked_reference_is_classified_but_not_scanned() -> None:
    root = "https://www.example.com/"
    session = (
        "https://session.example.com/session?action=register"
        "&userOrigin=EXAMPLE&ptrt=https%3A%2F%2Fwww.example.com%2F"
    )
    fetcher = _GraphFetcher(
        pages={"www.example.com/": '<a href="' + session + '">Register</a>'}
    )
    scope = Scope.resolve(root, include_subdomains=True)
    scoped = ScopedFetcher(inner=fetcher, scope=scope)
    source = CrawlSource(scoped, start_url=root, max_urls=20, max_depth=2)
    stats: list[Stat] = []

    await run_hunt_stream(
        scope=scope,
        sources=[source],
        scanner=_NoopScanner(),
        trusted_base=Origin("https", "www.example.com"),
        scoped=scoped,
        workers=1,
        queue_size=8,
        on_stat=stats.append,
    )

    classification = next(
        event
        for event in stats
        if event.kind == "classification"
        and event.url == session
        and event.candidate_status == "reference_qualified"
    )
    assert "ptrt" in classification.reason
    assert not any(
        event.kind == "scan" and event.url == session
        for event in stats
    )
    # Reference-only matches never receive queue-admission telemetry.
    assert not any(
        event.kind == "candidate" and event.url == session
        for event in stats
    )
    assert session not in fetcher.requests
    assert "https://session.example.com/robots.txt" in fetcher.requests
