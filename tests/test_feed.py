"""URL feeds (stdin / targets file), tested offline against the lab.

A feed reads URLs someone already gathered and streams them into the same hunt.
Two invariants matter and are proven here:

* **Equivalence.** Feeding in exactly the URLs discovery would have found yields
  exactly the same confirmed findings and the same recon arithmetic -- a feed is
  an input swap, not a behaviour change. Compared as sets on nonce-free
  vulnerability identity, never on order.
* **Scope is still enforced.** A feed never pre-filters by scope; off-scope and
  look-alike lines are dropped by the one central gate and counted in
  ``scope_dropped``, so nothing off-scope is ever scanned even when piped in.

Plus the mechanics: a fast feed can't flood the bounded pipeline, and the line
parser skips blanks, comments and non-URLs.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

from redirectible.canary.sink import create_sink_app
from redirectible.differential.origin import Origin
from redirectible.discovery.active import CrawlSource, JsMineSource, SitemapSource
from redirectible.discovery.feed import (
    LineReader,
    StdinSource,
    TargetsFileSource,
    parse_feed_line,
)
from redirectible.discovery.filter import url_template
from redirectible.engine.finding import Finding
from redirectible.engine.hunt import HuntResult, run_hunt
from redirectible.engine.pipeline import run_hunt_stream
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner
from redirectible.engine.scope import Scope, ScopedFetcher
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST

_HOST = "trusted.com"


def _scoped_lab() -> ScopedFetcher:
    sched = ProbeScheduler(
        AsgiFetcher(create_app()), ProbeConfig(concurrency=8, per_host_interval=0.0)
    )
    return ScopedFetcher(sched, Scope.resolve(_HOST))


def _scanner(scoped: ScopedFetcher) -> Scanner:
    return Scanner(
        lab_fetcher=scoped,
        canary_host=CANARY_HOST,
        canary_fetcher=AsgiFetcher(create_sink_app(), "canary"),
        canary_base="http://canary",
    )


def _active_sources(scoped: ScopedFetcher) -> list[CrawlSource | SitemapSource | JsMineSource]:
    start = f"https://{_HOST}/"
    return [
        CrawlSource(scoped, max_depth=2, start_url=start),
        SitemapSource(scoped, start_url=start),
        JsMineSource(scoped, start_url=start),
    ]


def _vuln_identity(f: Finding) -> tuple[str, str | None, str | None, int, int, bool]:
    return (
        url_template(f.target),
        f.param,
        f.surface,
        int(f.severity),
        int(f.confidence_tier),
        f.dangerous,
    )


def _reader_from(lines: list[str]) -> LineReader:
    """A LineReader test seam that replays a fixed list of input lines."""

    async def _gen() -> AsyncIterator[str]:
        for line in lines:
            yield line

    return _gen


async def _collect(sources: list[CrawlSource | SitemapSource | JsMineSource]) -> list[str]:
    """Drain the active discovery sources into the raw URL list they emit."""
    scope = Scope.resolve(_HOST)
    urls: list[str] = []
    for source in sources:
        async for url in source.urls(scope):
            urls.append(url)
    return urls


# --- the line parser --------------------------------------------------------


def test_parse_feed_line_accepts_absolute_http_urls() -> None:
    assert parse_feed_line("https://trusted.com/go?next=/x") == "https://trusted.com/go?next=/x"
    assert parse_feed_line("  http://trusted.com/a  ") == "http://trusted.com/a"


def test_parse_feed_line_skips_blanks_comments_and_non_urls() -> None:
    assert parse_feed_line("") is None
    assert parse_feed_line("   ") is None
    assert parse_feed_line("# a comment") is None
    assert parse_feed_line("not-a-url") is None
    assert parse_feed_line("ftp://trusted.com/x") is None  # wrong scheme
    assert parse_feed_line("/just/a/path") is None  # no host


# --- equivalence: a feed of the discovered URLs == discovering them ---------


async def _run_feed(source: StdinSource | TargetsFileSource, *, stream: bool) -> HuntResult:
    scoped = _scoped_lab()
    if stream:
        return await run_hunt_stream(
            scope=Scope.resolve(_HOST),
            sources=[source],
            scanner=_scanner(scoped),
            trusted_base=Origin("https", _HOST),
            scoped=scoped,
            workers=4,
            queue_size=8,
        )
    return await run_hunt(
        scope=Scope.resolve(_HOST),
        sources=[source],
        scanner=_scanner(scoped),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )


async def test_feed_of_discovered_urls_matches_discovered_run() -> None:
    # What discovery finds on the lab.
    discovered = await run_hunt(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(_scoped_lab()),
        scanner=_scanner(_scoped_lab()),
        trusted_base=Origin("https", _HOST),
        scoped=_scoped_lab(),
    )
    want = {_vuln_identity(f) for f in discovered.findings if f.confirmed}
    assert want, "the lab must yield confirmed findings to compare"

    # The exact same URLs, replayed through a feed.
    urls = await _collect(_active_sources(_scoped_lab()))

    for stream in (False, True):
        fed = await _run_feed(StdinSource(reader=_reader_from(urls)), stream=stream)
        got = {_vuln_identity(f) for f in fed.findings if f.confirmed}
        assert got == want, f"stream={stream}: feed findings differ from discovery"
        assert fed.recon.candidates == discovered.recon.candidates
        assert fed.recon.qualifying == discovered.recon.qualifying
        assert fed.recon.discovered == discovered.recon.discovered
        assert fed.recon.scope_dropped == 0


async def test_targets_file_matches_stdin(tmp_path: Path) -> None:
    urls = await _collect(_active_sources(_scoped_lab()))
    path = tmp_path / "urls.txt"
    path.write_text("\n".join(urls) + "\n", encoding="utf-8")

    from_file = await _run_feed(TargetsFileSource(path), stream=False)
    from_stdin = await _run_feed(StdinSource(reader=_reader_from(urls)), stream=False)

    assert {_vuln_identity(f) for f in from_file.findings} == {
        _vuln_identity(f) for f in from_stdin.findings
    }
    assert from_file.recon.candidates == from_stdin.recon.candidates


# --- scope is still enforced on piped input ---------------------------------


async def test_feed_drops_offscope_and_lookalike_lines() -> None:
    lines = [
        f"https://{_HOST}/go?next=/legit",  # in scope
        "https://evil.example/x?next=/y",  # off scope
        "https://trusted.com.evil.com/z?url=/a",  # look-alike (suffix trick)
        "# a comment line",  # skipped by the parser
        "",  # blank, skipped
    ]
    result = await _run_feed(StdinSource(reader=_reader_from(lines)), stream=True)

    # Two real URLs were off-scope; the central gate dropped and counted them.
    assert result.recon.scope_dropped == 2
    assert result.recon.discovered == 1
    # Nothing off-scope became a candidate.
    assert all("evil" not in c.url for c in result.candidates)
    assert all("evil" not in f.target for f in result.findings)


# --- backpressure: a fast feed can't flood the bounded pipeline -------------


class _Gap:
    produced = 0
    scanned = 0
    peak = 0


def _flood_reader(n: int, gap: _Gap) -> LineReader:
    async def _gen() -> AsyncIterator[str]:
        for i in range(n):
            gap.produced += 1
            gap.peak = max(gap.peak, gap.produced - gap.scanned)
            yield f"https://{_HOST}/s{i}/go?next=/x\n"

    return _gen


class _SlowScanner:
    def __init__(self, gap: _Gap, delay: float) -> None:
        self._gap = gap
        self._delay = delay

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        await asyncio.sleep(self._delay)
        self._gap.scanned += 1
        return []


async def test_feed_intake_is_bounded_under_backpressure() -> None:
    gap = _Gap()
    n = 40
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[StdinSource(reader=_flood_reader(n, gap))],
        scanner=_SlowScanner(gap, delay=0.01),
        trusted_base=Origin("https", _HOST),
        scoped=_scoped_lab(),
        workers=1,
        queue_size=1,
    )
    assert gap.scanned == n  # every piped URL was eventually tested
    # A fast feed cannot run far ahead of a slow scanner: a handful of in-flight
    # slots, not the whole list. An unbounded intake would show a peak near n.
    assert gap.peak <= 12, f"feed ran {gap.peak} ahead; backpressure failed"
