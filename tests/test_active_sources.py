"""Active discovery against the local lab: crawl, sitemap, JS mining.

Entirely offline: the lab ASGI app is driven in-process via ``AsgiFetcher``. A
recording wrapper captures every URL the sources try to fetch, so the tests can
prove the crawler never touches the off-host decoy or a robots-disallowed path.
"""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from typing import Any

import pytest

from redirectible.detect import ProbeResponse
from redirectible.discovery.active import (
    ACTIVE_SOURCES,
    CrawlSource,
    JsMineSource,
    SitemapSource,
    render_links,
)
from redirectible.discovery.active._html import extract_links
from redirectible.discovery.active.jsmine import mine_js
from redirectible.discovery.active.sitemap import _parse_sitemap
from redirectible.engine.browser_verify import playwright_available
from redirectible.engine.concurrency import HostRateLimiter, RateLimitedFetcher
from redirectible.engine.probe import AsgiFetcher, Fetcher
from redirectible.engine.scope import Scope, ScopeView
from redirectible.lab.app import SPA_RENDERED_LINK, create_app


@dataclass
class _GraphFetcher:
    """An offline fetcher serving a fixed path->HTML graph, recording fetches.

    Lets the crawler tests control the link graph exactly, to prove the URL cap
    and loop-safe dedup without depending on the lab's shape.
    """

    pages: dict[str, str]
    seen: list[str] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.seen.append(url)
        path = urlsplit(url).path or "/"
        return ProbeResponse(status_code=200, headers={}, text=self.pages.get(path, ""))


@dataclass
class _HostGraphFetcher:
    """An offline fetcher serving a host-aware ``"host/path" -> HTML`` graph.

    Unlike :class:`_GraphFetcher` it keys on host *and* path, so a crawl can span
    subdomains (``a.example.com`` -> ``b.example.com``) under a subtree scope.
    """

    pages: dict[str, str]
    seen: list[str] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.seen.append(url)
        parts = urlsplit(url)
        key = f"{parts.hostname}{parts.path or '/'}"
        return ProbeResponse(status_code=200, headers={}, text=self.pages.get(key, ""))


@dataclass
class _Recorder:
    """A Fetcher that records every URL it is asked to fetch, then delegates."""

    inner: Fetcher
    seen: list[str] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.seen.append(url)
        return await self.inner.fetch(url, headers, method=method, body=body)


def _lab_fetcher() -> _Recorder:
    return _Recorder(AsgiFetcher(create_app()))


def _scope() -> Scope:
    return Scope.resolve("trusted.com")


async def _collect(source: object, scope: Scope) -> list[str]:
    assert isinstance(source, (CrawlSource, SitemapSource, JsMineSource))
    return [url async for url in source.urls(scope)]


# --- crawler ---------------------------------------------------------------


async def test_crawler_discovers_linked_vuln_endpoints() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(CrawlSource(fetcher, max_depth=2), _scope())
    joined = "\n".join(got)
    assert "https://trusted.com/vuln/startswith?next=https://trusted.com/home" in got
    assert "/vuln/substring?url=/account" in joined
    assert "/vuln/denylist_protocol?redirect_uri=/oauth/callback" in joined
    assert "/vuln/sink_location" in joined  # discovered via a <form action>


async def test_crawl_reaches_every_manifest_endpoint_via_hub() -> None:
    # The /pages/all hub (linked from /) means a depth-2 crawl reaches every
    # vulnerable, safe and fuzz-only endpoint, so a live dashboard run populates
    # the full surface. sink_authed is the one exception: robots.txt disallows
    # it, so a correct crawler never yields it.
    from redirectible.lab.manifest import FUZZ_MANIFEST, MANIFEST

    got = await _collect(CrawlSource(_lab_fetcher(), max_depth=2), _scope())
    joined = "\n".join(got)
    missing = [
        e.path
        for e in (*MANIFEST, *FUZZ_MANIFEST)
        if "sink_authed" not in e.path and e.path not in joined
    ]
    assert not missing, f"depth-2 crawl missed: {missing}"
    assert not any("sink_authed" in u for u in got)  # robots still honoured
    assert not any("deep-reach" in u for u in got)  # hub must not shortcut the depth-4 marker


async def test_crawler_never_fetches_offhost() -> None:
    fetcher = _lab_fetcher()
    # Exhaustive (unbounded depth): the whole graph, including the deep lookalike.
    got = await _collect(CrawlSource(fetcher), _scope())
    assert not any("evil.example" in u for u in got)
    assert not any("evil.example" in u for u in fetcher.seen)
    assert all("trusted.com" in u for u in fetcher.seen)


async def test_crawler_drops_lookalike_host() -> None:
    # trusted.com.evil.example contains "trusted.com" but its registrable domain
    # is evil.example -- the scope lock must never fetch or emit it.
    fetcher = _lab_fetcher()
    got = await _collect(CrawlSource(fetcher), _scope())
    assert not any("trusted.com.evil.example" in u for u in got)
    assert not any("trusted.com.evil.example" in u for u in fetcher.seen)


async def test_crawler_respects_robots_disallow() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(CrawlSource(fetcher), _scope())
    # /vuln/sink_authed is Disallow'd in robots.txt: discovered as a link but
    # never fetched, and not emitted.
    assert not any("sink_authed" in u for u in got)
    assert not any("sink_authed" in u for u in fetcher.seen)


async def test_crawler_recurses_past_depth_two_to_a_deep_endpoint() -> None:
    # The depth-4 "deep-reach" marker is reachable only by recursing past the
    # old depth-2 limit: / -> /pages/more -> /pages/level3 -> /pages/level4.
    capped = _lab_fetcher()
    got_capped = await _collect(CrawlSource(capped, max_depth=2), _scope())
    assert not any("deep-reach" in u for u in got_capped)

    exhaustive = _lab_fetcher()
    got_deep = await _collect(CrawlSource(exhaustive), _scope())
    assert any("deep-reach" in u for u in got_deep)


async def test_crawler_max_depth_ceiling_bounds_recursion() -> None:
    # netloc_endswith is linked from /pages/more (depth 2). A depth-1 ceiling
    # never fetches /pages/more, so it is not discovered; depth 2 reaches it.
    shallow = _lab_fetcher()
    got_shallow = await _collect(CrawlSource(shallow, max_depth=1), _scope())
    assert not any("netloc_endswith" in u for u in got_shallow)

    deeper = _lab_fetcher()
    got_deeper = await _collect(CrawlSource(deeper, max_depth=2), _scope())
    assert any("netloc_endswith" in u for u in got_deeper)


async def test_crawler_stops_exactly_at_max_urls() -> None:
    # / links to 10 children, so 11 URLs are reachable; a cap of 5 yields 5.
    pages = {"/": "".join(f'<a href="/{i}">{i}</a>' for i in range(1, 11))}
    fetcher = _GraphFetcher(pages)
    start = "https://cap.test/"
    source = CrawlSource(fetcher, max_urls=5, start_url=start)
    got = [u async for u in source.urls(Scope.resolve("cap.test"))]
    assert len(got) == 5


async def test_crawler_dedup_is_loop_safe() -> None:
    # /a <-> /b is a cycle and /a links to itself; a loop-safe crawl visits each
    # page once and terminates.
    pages = {
        "/": '<a href="/a">a</a>',
        "/a": '<a href="/b">b</a><a href="/a">self</a>',
        "/b": '<a href="/a">back</a>',
    }
    fetcher = _GraphFetcher(pages)
    start = "https://loop.test/"
    source = CrawlSource(fetcher, start_url=start)
    got = [u async for u in source.urls(Scope.resolve("loop.test"))]
    paths = sorted(urlsplit(u).path for u in got)
    assert paths == ["/", "/a", "/b"]
    for page in ("/", "/a", "/b"):
        assert sum(1 for u in fetcher.seen if urlsplit(u).path == page) == 1


# --- link extraction (real sites hide links in JS/JSON) --------------------


def test_extract_links_finds_every_form_and_skips_non_nav() -> None:
    html = """
    <html><body>
      <a href="/a/anchor">anchor</a>
      <form action="/a/form"><input></form>
      <iframe src="/a/iframe"></iframe>
      <frame src="/a/frame">
      <div data-href="/a/data-href" data-url="/a/data-url" data-link="/a/data-link"></div>
      <a href="#frag">frag</a>
      <a href="mailto:x@trusted.com">mail</a>
      <a href="javascript:void(0)">js</a>
      <a href="tel:+1000">tel</a>
      <script type="application/json">
        {"api": "https://trusted.com/a/abs-in-json", "next": "/a/root-rel-in-json"}
      </script>
    </body></html>
    """
    got = set(extract_links(html))
    # Every URL-bearing form is found: attrs, frame src, data-*, absolute, root-rel.
    for expected in (
        "/a/anchor",
        "/a/form",
        "/a/iframe",
        "/a/frame",
        "/a/data-href",
        "/a/data-url",
        "/a/data-link",
        "https://trusted.com/a/abs-in-json",
        "/a/root-rel-in-json",
    ):
        assert expected in got, f"extract_links missed {expected}"
    # Non-navigational schemes and in-page anchors are skipped.
    assert not any(v.startswith(("#", "mailto:", "javascript:", "tel:")) for v in got)


def test_extract_links_captures_every_url_form_deduped_and_ordered() -> None:
    # Spec E1: every URL-bearing form is surfaced -- img/script src, srcset
    # (split on commas, width/density descriptors dropped), poster, meta
    # refresh, CSS url(), protocol-relative and absolute -- deduped keeping the
    # first occurrence, in document order.
    html = """
    <img src="/i/img.png" srcset="/i/small.png 480w, https://trusted.com/i/large.png 1024w">
    <video poster="/i/poster.jpg"></video>
    <script src="/j/app.js"></script>
    <meta http-equiv="refresh" content="0; url=/r/meta-redirect">
    <div style="background: url(/c/bg.png)"></div>
    <a href="//cdn.trusted.com/proto-rel">x</a>
    <a href="/a/first">1</a>
    <a href="/a/first">dup</a>
    <a href="https://trusted.com/a/abs">abs</a>
    """
    links = extract_links(html)

    for expected in (
        "/i/img.png",
        "/i/small.png",
        "https://trusted.com/i/large.png",  # srcset second candidate, descriptor dropped
        "/i/poster.jpg",
        "/j/app.js",
        "/r/meta-redirect",
        "/c/bg.png",
        "//cdn.trusted.com/proto-rel",
        "/a/first",
        "https://trusted.com/a/abs",
    ):
        assert expected in links, f"extract_links missed {expected}"

    # No width/density descriptor leaks in from the srcset.
    assert not any(v.endswith(("w", "x")) and " " in v for v in links)
    assert "480w" not in links and "1024w" not in links

    # Deduped, preserving first-seen order.
    assert len(links) == len(set(links))
    assert links.count("/a/first") == 1
    # Document order is preserved: img before script before the anchors.
    assert links.index("/i/img.png") < links.index("/j/app.js") < links.index("/a/first")
    assert links.index("/a/first") < links.index("https://trusted.com/a/abs")


async def test_crawler_surfaces_offscope_targets_and_never_fetches_them() -> None:
    # Spec E1: an in-scope page links an off-scope host. The off-scope target is
    # handed to on_offscope exactly once and is NEVER fetched; in-scope links are
    # still crawled as before.
    pages = {
        "trusted.com/": (
            '<a href="/in-scope">in</a>'
            '<a href="https://evil.com/landing">out</a>'
            '<a href="https://evil.com/landing">out-again</a>'  # same off-scope target
        ),
        "trusted.com/in-scope": '<a href="https://evil.com/other">out2</a>',
    }
    fetcher = _HostGraphFetcher(pages)
    offscope: list[tuple[str, str]] = []
    source = CrawlSource(
        fetcher,
        start_url="https://trusted.com/",
        on_offscope=lambda target, src: offscope.append((target, src)),
    )
    got = [u async for u in source.urls(Scope.resolve("trusted.com"))]

    # In-scope crawl proceeds as normal.
    assert any(u.endswith("/in-scope") for u in got)
    # Off-scope targets were surfaced, each distinct target once.
    surfaced = {t for t, _ in offscope}
    assert surfaced == {"https://evil.com/landing", "https://evil.com/other"}
    assert [t for t, _ in offscope].count("https://evil.com/landing") == 1
    # The off-scope host was never fetched.
    fetched_hosts = {urlsplit(u).hostname for u in fetcher.seen}
    assert "evil.com" not in fetched_hosts
    assert "trusted.com" in fetched_hosts
    # Off-scope URLs are never yielded as discovered candidates.
    assert not any("evil.com" in u for u in got)


async def test_crawler_crawls_previously_offscope_host_after_live_scope_widens() -> None:
    # Spec E3: once the live scope is widened, a host that was off-scope before is
    # crawled on the next pass.
    from redirectible.engine.scope import LiveScope

    pages = {
        "trusted.com/": '<a href="https://partner.com/landing">p</a>',
        "partner.com/landing": '<a href="/deep">d</a>',
        "partner.com/deep": "",
    }
    live = LiveScope(Scope.resolve("trusted.com"))

    # First pass: partner.com is off-scope, surfaced, not fetched.
    first_fetcher = _HostGraphFetcher(pages)
    offscope: list[str] = []
    first = CrawlSource(
        first_fetcher,
        start_url="https://trusted.com/",
        on_offscope=lambda target, src: offscope.append(target),
    )
    _ = [u async for u in first.urls(live)]
    assert "https://partner.com/landing" in offscope
    assert "partner.com" not in {urlsplit(u).hostname for u in first_fetcher.seen}

    # Operator promotes partner.com; the same live scope now admits it.
    assert live.promote("partner.com") is True

    # Second pass seeded at the promoted host: it is now crawled to its depth.
    second_fetcher = _HostGraphFetcher(pages)
    second = CrawlSource(second_fetcher, start_url="https://partner.com/landing")
    got = [u async for u in second.urls(live)]
    assert any(u.endswith("/deep") for u in got)
    assert "partner.com" in {urlsplit(u).hostname for u in second_fetcher.seen}


async def test_crawler_follows_link_found_only_in_inline_json() -> None:
    # B's link to C exists only inside an inline <script> JSON blob, not an <a>.
    pages = {
        "/": '<a href="/b">b</a>',
        "/b": '<script>window.__NEXT__={"route":"/c"};</script>',
        "/c": '<a href="/c">self</a>',
    }
    fetcher = _GraphFetcher(pages)
    source = CrawlSource(fetcher, start_url="https://trusted.com/")
    got = [u async for u in source.urls(Scope.resolve("trusted.com"))]
    paths = {urlsplit(u).path for u in got}
    assert {"/", "/b", "/c"} <= paths  # reached C via the JSON-only link


async def test_crawler_follows_in_scope_subdomain_under_subtree_scope() -> None:
    # With explicit subtree scope, a page linking a sibling subdomain is
    # followed: a.example.com -> b.example.com -> b.example.com/deep.
    pages = {
        "a.example.com/": '<a href="https://b.example.com/landing">b</a>',
        "b.example.com/landing": '<a href="/deep">d</a>',
        "b.example.com/deep": "",
    }
    fetcher = _HostGraphFetcher(pages)
    source = CrawlSource(fetcher, start_url="https://a.example.com/")
    scope = Scope.resolve("example.com", include_subdomains=True)
    got = [u async for u in source.urls(scope)]
    assert any("b.example.com/landing" in u for u in got)
    assert any("b.example.com/deep" in u for u in got)


async def test_crawler_exact_host_does_not_follow_subdomain() -> None:
    # --exact-host locks to the one host: the b.example.com link is out of scope,
    # never enqueued and never fetched.
    pages = {
        "a.example.com/": '<a href="https://b.example.com/landing">b</a>',
        "b.example.com/landing": "x",
    }
    fetcher = _HostGraphFetcher(pages)
    scope = Scope.resolve("a.example.com", exact_host=True)
    source = CrawlSource(fetcher, start_url="https://a.example.com/")
    got = [u async for u in source.urls(scope)]
    assert not any("b.example.com" in u for u in got)
    assert not any("b.example.com" in u for u in fetcher.seen)


# --- headless rendering ----------------------------------------------------


async def test_crawler_render_finds_js_injected_links() -> None:
    # /pages/spa builds its one link in script: the static extractor sees none,
    # but a rendering crawler surfaces it (fake renderer, offline).
    async def fake_render(
        url: str, _scope: ScopeView, _policy: Callable[[str], Awaitable[bool]]
    ) -> list[str] | None:
        return [SPA_RENDERED_LINK] if url.endswith("/pages/spa") else []

    static = _lab_fetcher()
    got_static = await _collect(CrawlSource(static), _scope())
    assert not any("spa-link" in u for u in got_static)

    rendered = _lab_fetcher()
    source = CrawlSource(rendered, render=True, renderer=fake_render)
    got_rendered = [u async for u in source.urls(_scope())]
    assert any("spa-link" in u for u in got_rendered)
    assert source.render_degraded is False


async def test_crawler_render_degrades_cleanly_without_browser() -> None:
    # A renderer that reports no browser (None): the crawl falls back to static,
    # flags the degrade, and never crashes.
    async def no_browser(
        url: str, _scope: ScopeView, _policy: Callable[[str], Awaitable[bool]]
    ) -> list[str] | None:
        return None

    fetcher = _lab_fetcher()
    source = CrawlSource(fetcher, render=True, renderer=no_browser)
    got = [u async for u in source.urls(_scope())]
    assert source.render_degraded is True
    assert not any("spa-link" in u for u in got)
    # The static crawl still found the ordinary linked endpoints.
    assert any("netloc_endswith" in u for u in got)


async def test_render_links_extracts_from_rendered_dom() -> None:
    # The real headless renderer: an anchor injected by script shows up in the
    # rendered DOM. Skipped cleanly where no browser can launch (Playwright
    # absent, or present with no Chromium binary -- e.g. CI), since render_links
    # returns None in exactly that case.
    if not playwright_available():
        pytest.skip("Playwright not installed")
    html = (
        "<html><body><div id=a></div><script>"
        "var e=document.createElement('a');"
        "e.setAttribute('h'+'ref','/x?next=/y');"
        "document.getElementById('a').appendChild(e);"
        "</script></body></html>"
    )
    url = "data:text/html," + urllib.parse.quote(html)
    links = await render_links(url)
    if links is None:
        pytest.skip("no Chromium browser available")
    assert "/x?next=/y" in links


@dataclass
class _LatencyFetcher:
    """A graph fetcher that sleeps ``rtt`` seconds per fetch, recording order.

    Lets a test prove the crawl fetches a level's pages concurrently: with N
    leaves at one depth, a serial crawl needs ``(N + 1) * rtt`` wall time while a
    concurrent one needs about two round trips (the root, then the batch).
    """

    pages: dict[str, str]
    rtt: float
    seen: list[str] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.seen.append(url)
        await asyncio.sleep(self.rtt)
        path = urlsplit(url).path or "/"
        return ProbeResponse(status_code=200, headers={}, text=self.pages.get(path, ""))


@dataclass
class _TimedRecorder:
    """A Fetcher that records the wall-clock moment each fetch actually runs."""

    inner: Fetcher
    stamps: list[float] = field(default_factory=list)

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.stamps.append(time.perf_counter())
        return await self.inner.fetch(url, headers, method=method, body=body)


async def test_crawler_fetches_a_depth_level_concurrently() -> None:
    # Root links to N leaves, all at depth 1. A serial crawl would pay one RTT
    # per page ((N + 1) * rtt); the parallel crawl fetches the whole level in one
    # batch, so wall time is about two RTTs regardless of N.
    rtt = 0.05
    n = 8
    leaves = [f"/p{i}" for i in range(n)]
    root = "".join(f"<a href='{p}'>x</a>" for p in leaves)
    pages = {"/": root} | {p: "" for p in leaves}
    fetcher = _LatencyFetcher(pages, rtt=rtt)
    source = CrawlSource(fetcher, concurrency=n, start_url="https://par.test/")

    start = time.perf_counter()
    got = [u async for u in source.urls(Scope.resolve("par.test"))]
    elapsed = time.perf_counter() - start

    # Every leaf was discovered (the set is identical to a serial crawl's).
    paths = {urlsplit(u).path for u in got}
    assert paths == {"/", *leaves}
    # Serial would need >= (n + 1) * rtt = 0.45s; concurrent is ~2 * rtt.
    assert elapsed < (n / 2) * rtt, f"crawl was not concurrent: {elapsed:.3f}s"


async def test_crawler_parallel_pool_still_obeys_rate_limiter() -> None:
    # The same HostRateLimiter that caps the serial hunt must still cap the
    # parallel crawl: the concurrency pool removes the stall, it does not raise
    # the per-host request rate.
    rate = 10.0
    n_leaves = 20
    leaves = [f"/p{i}" for i in range(n_leaves)]
    root = "".join(f"<a href='{p}'>x</a>" for p in leaves)
    pages = {"/": root} | {p: "" for p in leaves}
    recorder = _TimedRecorder(_GraphFetcher(pages))
    limiter = HostRateLimiter(rate)
    limited = RateLimitedFetcher(recorder, limiter)
    source = CrawlSource(limited, concurrency=n_leaves, start_url="https://rl.test/")

    start = time.perf_counter()
    got = [u async for u in source.urls(Scope.resolve("rl.test"))]
    elapsed = time.perf_counter() - start

    total = n_leaves + 1  # root + every leaf
    assert len(got) == total
    # Token bucket: burst = max(1, rate) tokens up front, then `rate`/s. The
    # pool cannot outrun that, so the run cannot finish faster than the bucket
    # allows -- proof the rate ceiling held despite N concurrent fetches.
    min_elapsed = (total - max(1.0, rate)) / rate
    assert elapsed >= min_elapsed * 0.9, f"parallel pool outran the rate: {elapsed:.3f}s"
    # No 1-second window ever holds more than burst + rate requests.
    stamps = sorted(recorder.stamps)
    ceiling = max(1.0, rate) + rate
    for i, t0 in enumerate(stamps):
        in_window = sum(1 for t in stamps[i:] if t < t0 + 1.0)
        assert in_window <= ceiling, f"{in_window} fetches in one second (> {ceiling})"


# --- sitemap ---------------------------------------------------------------


async def test_sitemap_discovers_in_scope_locs() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(SitemapSource(fetcher), _scope())
    assert "https://trusted.com/vuln/startswith?next=/a" in got
    assert "https://trusted.com/vuln/decode_once?continue=/b" in got
    assert "https://trusted.com/vuln/denylist_http_prefix?RelayState=/c" in got
    assert not any("evil.example" in u for u in got)


def test_parse_sitemap_splits_urlset_and_index() -> None:
    urlset = (
        '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://x.test/a</loc></url><url><loc>https://x.test/b</loc></url></urlset>"
    )
    pages, children = _parse_sitemap(urlset)
    assert pages == ["https://x.test/a", "https://x.test/b"]
    assert children == []
    index = (
        '<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://x.test/sm1.xml</loc></sitemap></sitemapindex>"
    )
    pages, children = _parse_sitemap(index)
    assert pages == []
    assert children == ["https://x.test/sm1.xml"]


# --- JS mining -------------------------------------------------------------


async def test_jsmine_extracts_sink_urls_from_served_js() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(JsMineSource(fetcher), _scope())
    joined = "\n".join(got)
    assert "/vuln/sink_js?callback=" in joined
    assert "/vuln/startswith?next=/popup" in joined
    assert "/vuln/substring?url=/js-assign" in joined
    assert "trusted.com/vuln/sink_meta?dest=/x" in joined
    assert not any("evil.example" in u for u in got)


def test_mine_js_prioritises_sinks_and_drops_non_urls() -> None:
    script = 'var a=1; location.href="/go?next=/x"; var name="hello"; fetch("https://api.test/v1");'
    found = mine_js(script)
    assert "/go?next=/x" in found
    assert "https://api.test/v1" in found
    assert "hello" not in found


# --- registry --------------------------------------------------------------


def test_active_registry_keys_match_cli_tokens() -> None:
    assert set(ACTIVE_SOURCES) == {"crawl", "sitemap", "js"}
    fetcher = _lab_fetcher()
    for key, factory in ACTIVE_SOURCES.items():
        assert factory(fetcher).key == key


# --- crawler hardening regressions -----------------------------------------


def test_html_parser_handles_unquoted_attributes_and_separates_resources() -> None:
    from redirectible.discovery.active._html import (
        extract_navigation_links,
        extract_resource_links,
    )

    html = """
    <a href=/login?next=/home&amp;mode=1 onclick="location.href='/event-target'">Login</a>
    <form action=/auth/submit><input></form>
    <p>More information: https://parser.test/text-link</p>
    <img src=/assets/logo.png>
    <script src=/assets/app.js></script>
    <link rel=stylesheet href=/assets/site.css>
    <div data-redirect=/oauth/start></div>
    """
    navigation = extract_navigation_links(html)
    resources = extract_resource_links(html)

    assert "/login?next=/home&mode=1" in navigation
    assert "/auth/submit" in navigation
    assert "/oauth/start" in navigation
    assert "/event-target" in navigation
    assert "https://parser.test/text-link" in navigation
    assert "/assets/logo.png" in resources
    assert "/assets/app.js" in resources
    assert "/assets/site.css" in resources
    assert "/assets/logo.png" not in navigation
    assert "/assets/app.js" not in navigation


def test_normalize_url_canonicalizes_identity_but_preserves_query() -> None:
    from redirectible.discovery.active.crawler import normalize_url

    first = normalize_url("HTTPS://EXAMPLE.COM:443/login#top")
    second = normalize_url("https://example.com/login")
    assert first == second == "https://example.com/login"
    assert normalize_url("https://example.com:8443/a?x=1&x=2#frag") == (
        "https://example.com:8443/a?x=1&x=2"
    )
    assert normalize_url("https://user:pass@example.com/") is None
    assert normalize_url("file:///etc/passwd") is None
    assert normalize_url("https://") is None


async def test_crawler_discovers_in_scope_redirect_location_without_following_offscope() -> None:
    class RedirectFetcher:
        def __init__(self) -> None:
            self.seen: list[str] = []
            self.headers: list[Mapping[str, str] | None] = []

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            self.seen.append(url)
            self.headers.append(headers)
            if url.endswith("/robots.txt"):
                return ProbeResponse(status_code=200, headers={}, text="")
            if url.endswith("/start"):
                return ProbeResponse(
                    status_code=302,
                    headers={"location": "/login?next=/dashboard"},
                    text="",
                )
            if "/login" in url:
                return ProbeResponse(
                    status_code=200,
                    headers={"content-type": "text/html"},
                    text="<html></html>",
                )
            return ProbeResponse(status_code=200, headers={}, text="")

    fetcher = RedirectFetcher()
    source = CrawlSource(fetcher, start_url="https://redirect.test/start")
    got = [url async for url in source.urls(Scope.resolve("redirect.test"))]

    assert got == [
        "https://redirect.test/start",
        "https://redirect.test/login?next=/dashboard",
    ]
    assert all(
        headers is not None and headers.get("User-Agent", "").startswith("redirectible/")
        for headers in fetcher.headers
    )


async def test_crawler_never_follows_an_offscope_redirect_location() -> None:
    class OffscopeRedirectFetcher:
        def __init__(self) -> None:
            self.seen: list[str] = []

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            self.seen.append(url)
            if url.endswith("/start"):
                return ProbeResponse(
                    status_code=302,
                    headers={"location": "https://outside.test/landing"},
                    text="",
                )
            return ProbeResponse(status_code=200, headers={}, text="")

    fetcher = OffscopeRedirectFetcher()
    offscope: list[str] = []
    source = CrawlSource(
        fetcher,
        start_url="https://inside.test/start",
        on_offscope=lambda target, _source: offscope.append(target),
    )
    got = [url async for url in source.urls(Scope.resolve("inside.test"))]

    assert got == ["https://inside.test/start"]
    assert offscope == ["https://outside.test/landing"]
    assert not any("outside.test" in url for url in fetcher.seen)


async def test_crawler_uses_separate_robots_policy_for_each_origin() -> None:
    class PerOriginRobotsFetcher:
        def __init__(self) -> None:
            self.seen: list[str] = []

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            self.seen.append(url)
            parts = urlsplit(url)
            if parts.path == "/robots.txt" and parts.hostname == "api.example.com":
                return ProbeResponse(
                    status_code=200,
                    headers={},
                    text="User-agent: redirectible\nDisallow: /\n",
                )
            if parts.path == "/robots.txt":
                return ProbeResponse(status_code=200, headers={}, text="")
            if parts.hostname == "example.com":
                return ProbeResponse(
                    status_code=200,
                    headers={"content-type": "text/html"},
                    text=(
                        '<a href="https://api.example.com/private">private</a>'
                    ),
                )
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text="<html></html>",
            )

    fetcher = PerOriginRobotsFetcher()
    scope = Scope.resolve("example.com", include_subdomains=True)
    source = CrawlSource(fetcher, start_url="https://example.com/")
    got = [url async for url in source.urls(scope)]

    assert "https://example.com/" in got
    assert "https://api.example.com/private" not in got
    assert "https://api.example.com/robots.txt" in fetcher.seen
    assert "https://api.example.com/private" not in fetcher.seen


async def test_crawler_fails_closed_when_robots_fetch_has_transport_error() -> None:
    class BrokenRobotsFetcher:
        def __init__(self) -> None:
            self.seen: list[str] = []

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            self.seen.append(url)
            if url.endswith("/robots.txt"):
                from redirectible.engine.probe import TransportProbeError

                raise TransportProbeError("robots unavailable")
            return ProbeResponse(status_code=200, headers={}, text="<a href='/x'>x</a>")

    fetcher = BrokenRobotsFetcher()
    source = CrawlSource(fetcher, start_url="https://robots-error.test/")
    got = [url async for url in source.urls(Scope.resolve("robots-error.test"))]

    assert got == []
    assert fetcher.seen == ["https://robots-error.test/robots.txt"]


async def test_crawler_ignores_non_html_error_and_binary_responses() -> None:
    class TypedFetcher:
        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            if url.endswith("/robots.txt"):
                return ProbeResponse(status_code=200, headers={}, text="")
            if url.endswith("/"):
                return ProbeResponse(
                    status_code=200,
                    headers={"content-type": "image/png"},
                    text='<a href="/should-not-crawl">x</a>',
                )
            return ProbeResponse(
                status_code=404,
                headers={"content-type": "text/html"},
                text='<a href="/also-no">x</a>',
            )

    source = CrawlSource(TypedFetcher(), start_url="https://typed.test/")
    got = [url async for url in source.urls(Scope.resolve("typed.test"))]
    assert got == ["https://typed.test/"]


async def test_crawler_caps_frontier_when_page_has_many_links() -> None:
    pages = {
        "/": "".join(f'<a href="/p{i}">p</a>' for i in range(1000)),
    }
    fetcher = _GraphFetcher(pages)
    source = CrawlSource(fetcher, max_urls=4, start_url="https://bounded.test/")
    got = [url async for url in source.urls(Scope.resolve("bounded.test"))]
    assert len(got) == 4
    assert len({url for url in got}) == 4


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"concurrency": 0}, "concurrency"),
        ({"max_urls": 0}, "max_urls"),
        ({"max_depth": -1}, "max_depth"),
        ({"max_response_bytes": 0}, "max_response_bytes"),
        ({"max_links_per_page": 0}, "max_links_per_page"),
    ],
)
def test_crawler_rejects_invalid_resource_limits(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        CrawlSource(_GraphFetcher({}), **kwargs)


async def test_crawler_normalized_fragments_and_hosts_are_fetched_once() -> None:
    pages = {
        "/": (
            '<a href="/login#top">one</a>'
            '<a href="https://NORM.test/login">two</a>'
            '<a href="/login#bottom">three</a>'
        ),
        "/login": "<html></html>",
    }
    fetcher = _GraphFetcher(pages)
    source = CrawlSource(fetcher, start_url="https://norm.test/")
    got = [url async for url in source.urls(Scope.resolve("norm.test"))]

    assert got == ["https://norm.test/", "https://norm.test/login"]
    assert sum(1 for url in fetcher.seen if url.endswith("/login")) == 1


async def test_crawler_does_not_enqueue_static_assets_as_pages() -> None:
    pages = {
        "/": (
            '<a href="/login">login</a>'
            '<script src="/assets/app.js"></script>'
            '<img src="/assets/logo.png">'
            '<link rel="stylesheet" href="/assets/site.css">'
        ),
        "/login": "<html></html>",
    }
    fetcher = _GraphFetcher(pages)
    source = CrawlSource(fetcher, start_url="https://assets.test/")
    got = [url async for url in source.urls(Scope.resolve("assets.test"))]

    assert got == ["https://assets.test/", "https://assets.test/login"]
    assert not any("/assets/" in url for url in fetcher.seen)


async def test_crawler_extracts_json_response_url_values() -> None:
    class JsonFetcher:
        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            if url.endswith("/robots.txt"):
                return ProbeResponse(status_code=200, headers={}, text="")
            if url.endswith("/"):
                return ProbeResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    text='{"next":"/account","external":"https://json.test/profile"}',
                )
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text="<html></html>",
            )

    source = CrawlSource(JsonFetcher(), start_url="https://json.test/")
    got = [url async for url in source.urls(Scope.resolve("json.test"))]
    assert "https://json.test/account" in got
    assert "https://json.test/profile" in got


@pytest.mark.parametrize(
    ("robots_status", "expected_pages"),
    [(404, True), (410, True), (403, False), (503, False)],
)
async def test_crawler_robots_status_policy(
    robots_status: int, expected_pages: bool
) -> None:
    class RobotsStatusFetcher:
        def __init__(self) -> None:
            self.page_fetched = False

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            if url.endswith("/robots.txt"):
                return ProbeResponse(status_code=robots_status, headers={}, text="")
            self.page_fetched = True
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text="<html></html>",
            )

    fetcher = RobotsStatusFetcher()
    source = CrawlSource(fetcher, start_url="https://robots-policy.test/")
    got = [url async for url in source.urls(Scope.resolve("robots-policy.test"))]

    assert bool(got) is expected_pages
    assert fetcher.page_fetched is expected_pages


async def test_crawler_skips_oversized_page_body() -> None:
    class OversizedFetcher:
        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            if url.endswith("/robots.txt"):
                return ProbeResponse(status_code=200, headers={}, text="")
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text='<a href="/must-not-parse">x</a>' + (" " * 100),
            )

    source = CrawlSource(
        OversizedFetcher(),
        start_url="https://large.test/",
        max_response_bytes=32,
    )
    got = [url async for url in source.urls(Scope.resolve("large.test"))]
    assert got == ["https://large.test/"]


async def test_render_request_policy_checks_scope_and_robots_rules() -> None:
    class RenderPolicyFetcher:
        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            if url.endswith("/robots.txt"):
                return ProbeResponse(
                    status_code=200,
                    headers={},
                    text="User-agent: redirectible\nDisallow: /blocked\n",
                )
            return ProbeResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                text="<html></html>",
            )

    decisions: dict[str, bool] = {}

    async def fake_renderer(
        url: str,
        scope: ScopeView,
        request_policy: Callable[[str], Awaitable[bool]],
    ) -> list[str]:
        decisions["allowed"] = await request_policy("https://render-policy.test/allowed.js")
        decisions["robots_blocked"] = await request_policy(
            "https://render-policy.test/blocked.js"
        )
        decisions["offscope"] = await request_policy("https://outside.test/script.js")
        return []

    source = CrawlSource(
        RenderPolicyFetcher(),
        start_url="https://render-policy.test/",
        render=True,
        renderer=fake_renderer,
    )
    _ = [url async for url in source.urls(Scope.resolve("render-policy.test"))]

    assert decisions == {"allowed": True, "robots_blocked": False, "offscope": False}
