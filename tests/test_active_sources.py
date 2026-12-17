"""Active discovery against the local lab: crawl, sitemap, JS mining.

Entirely offline: the lab ASGI app is driven in-process via ``AsgiFetcher``. A
recording wrapper captures every URL the sources try to fetch, so the tests can
prove the crawler never touches the off-host decoy or a robots-disallowed path.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from redirectible.detect import ProbeResponse
from redirectible.discovery.active import (
    ACTIVE_SOURCES,
    CrawlSource,
    JsMineSource,
    SitemapSource,
)
from redirectible.discovery.active.jsmine import mine_js
from redirectible.discovery.active.sitemap import _parse_sitemap
from redirectible.engine.probe import AsgiFetcher, Fetcher
from redirectible.engine.scope import Scope
from redirectible.lab.app import create_app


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
    got = await _collect(CrawlSource(fetcher, depth=2), _scope())
    joined = "\n".join(got)
    assert "https://trusted.com/vuln/startswith?next=https://trusted.com/home" in got
    assert "/vuln/substring?url=/account" in joined
    assert "/vuln/denylist_protocol?redirect_uri=/oauth/callback" in joined
    assert "/vuln/sink_location" in joined  # discovered via a <form action>


async def test_crawler_never_fetches_offhost() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(CrawlSource(fetcher, depth=3), _scope())
    assert not any("evil.example" in u for u in got)
    assert not any("evil.example" in u for u in fetcher.seen)
    assert all("trusted.com" in u for u in fetcher.seen)


async def test_crawler_respects_robots_disallow() -> None:
    fetcher = _lab_fetcher()
    got = await _collect(CrawlSource(fetcher, depth=3), _scope())
    # /vuln/sink_authed is Disallow'd in robots.txt: discovered as a link but
    # never fetched, and not emitted.
    assert not any("sink_authed" in u for u in got)
    assert not any("sink_authed" in u for u in fetcher.seen)


async def test_crawler_respects_depth_limit() -> None:
    shallow = _lab_fetcher()
    got_shallow = await _collect(CrawlSource(shallow, depth=1), _scope())
    # netloc_endswith is only linked from /pages/more (one hop deeper).
    assert not any("netloc_endswith" in u for u in got_shallow)

    deep = _lab_fetcher()
    got_deep = await _collect(CrawlSource(deep, depth=2), _scope())
    assert any("netloc_endswith" in u for u in got_deep)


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
