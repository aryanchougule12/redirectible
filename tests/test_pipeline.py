"""The streaming pipeline, tested offline against the lab.

The invariant that matters most: ``run_hunt_stream`` must find the *same*
confirmed findings as the batch ``run_hunt`` -- parallelising is a performance
change, not a behaviour change. The rest proves the pipeline mechanics:
backpressure keeps bounded queues bounded, one shared limiter governs discovery
and scanning together, a URL from two sources is scanned once, and a mid-run
shutdown drains cleanly into valid partial results.

A finding's payload carries a fresh random canary nonce every run, so findings
are compared on their *vulnerability identity* -- endpoint template, param,
surface, severity, tier, dangerous-flag -- not on the nonce-bearing payload.
Streaming order is non-deterministic, so everything is compared as a set.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Mapping

import pytest

from redirectible.canary.sink import create_sink_app
from redirectible.detect import ProbeResponse
from redirectible.differential.origin import Origin
from redirectible.discovery.active import CrawlSource, JsMineSource, SitemapSource
from redirectible.discovery.filter import url_template
from redirectible.discovery.param_wordlist import parameter_family
from redirectible.discovery.synth import FuzzConfig
from redirectible.discovery.url_source import UrlSource
from redirectible.engine.concurrency import HostRateLimiter, RateLimitedFetcher
from redirectible.engine.finding import Finding
from redirectible.engine.hunt import run_hunt
from redirectible.engine.pipeline import ParamScanner, run_hunt_stream
from redirectible.engine.probe import AsgiFetcher, Fetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner
from redirectible.engine.scope import Scope, ScopedFetcher, ScopeView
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


def _active_sources(scoped: ScopedFetcher) -> list[UrlSource]:
    start = f"https://{_HOST}/"
    return [
        CrawlSource(scoped, max_depth=2, start_url=start),
        SitemapSource(scoped, start_url=start),
        JsMineSource(scoped, start_url=start),
    ]


def _vuln_identity(f: Finding) -> tuple[str, str | None, str | None, int, int, bool]:
    """The stable identity of a finding (nonce-free, representative-free)."""
    return (
        url_template(f.target),
        f.param,
        f.surface,
        int(f.severity),
        int(f.confidence_tier),
        f.dangerous,
    )


# --- the invariant ----------------------------------------------------------


async def test_stream_finds_same_confirmed_findings_as_batch() -> None:
    batch_scoped = _scoped_lab()
    batch = await run_hunt(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(batch_scoped),
        scanner=_scanner(batch_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=batch_scoped,
    )

    stream_scoped = _scoped_lab()
    stream = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(stream_scoped),
        scanner=_scanner(stream_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=stream_scoped,
        workers=4,
        queue_size=8,
    )

    batch_confirmed = {_vuln_identity(f) for f in batch.findings if f.confirmed}
    stream_confirmed = {_vuln_identity(f) for f in stream.findings if f.confirmed}
    assert batch_confirmed, "the lab must yield confirmed findings to compare"
    assert stream_confirmed == batch_confirmed

    # The recon arithmetic is deterministic and must match exactly.
    assert stream.recon.discovered == batch.recon.discovered
    assert stream.recon.candidates == batch.recon.candidates
    assert stream.recon.qualifying == batch.recon.qualifying


async def test_stream_reports_findings_live() -> None:
    scoped = _scoped_lab()
    live: list[Finding] = []
    result = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(scoped),
        scanner=_scanner(scoped),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        on_finding=live.append,
    )
    # Every finding reached the live reporter exactly once as it was produced.
    assert len(live) == len(result.findings)
    assert {_vuln_identity(f) for f in live} == {
        _vuln_identity(f) for f in result.findings
    }


# --- shared dedup -----------------------------------------------------------


class _CountingScanner:
    """Records every (entry, param) it is asked to scan; finds nothing."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        self.calls.append((entry, param))
        return []


class _FixedSource:
    """Yields a fixed list of URLs (ignores scope-driven discovery)."""

    def __init__(self, key: str, urls: list[str]) -> None:
        self.key = key
        self._urls = urls

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        for url in self._urls:
            yield url


async def test_candidate_telemetry_tracks_queue_admission_and_scan_lifecycle() -> None:
    from redirectible.engine.pipeline import Stat

    url = f"https://{_HOST}/go?next=/account&returnTo=/home"
    scoped = _scoped_lab()
    stats: list[Stat] = []
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FixedSource("fixture", [url])],
        scanner=_CountingScanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=1,
        on_stat=stats.append,
    )

    admitted = [
        stat for stat in stats
        if stat.kind == "candidate" and stat.candidate_status == "queued"
    ]
    assert {(stat.url, stat.param) for stat in admitted} == {
        (url, "next"),
        (url, "returnTo"),
    }
    assert all(stat.source == "fixture" for stat in admitted)
    assert all(stat.priority for stat in admitted)
    assert all(stat.family == parameter_family(stat.param) for stat in admitted)
    assert all(not stat.synthetic for stat in admitted)

    for stat in admitted:
        queue_index = stats.index(stat)
        scan = next(
            event for event in stats[queue_index + 1:]
            if event.kind == "scan" and event.url == url and event.param == stat.param
        )
        assert scan.scan_status in {"scanning", "completed"}


async def test_candidate_limit_is_visible_but_not_counted_as_admitted() -> None:
    from redirectible.engine.pipeline import Stat

    url = f"https://{_HOST}/go?next=/account&returnTo=/home"
    scoped = _scoped_lab()
    stats: list[Stat] = []
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FixedSource("fixture", [url])],
        scanner=_CountingScanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=1,
        max_candidates=1,
        on_stat=stats.append,
    )

    candidate_events = [stat for stat in stats if stat.kind == "candidate"]
    assert sum(stat.candidate_status == "queued" for stat in candidate_events) == 1
    assert sum(stat.candidate_status == "limit_reached" for stat in candidate_events) == 1
    limited = next(
        stat for stat in candidate_events if stat.candidate_status == "limit_reached"
    )
    assert limited.reason == "max_candidates_reached"


async def test_url_from_two_sources_is_scanned_once() -> None:
    url = f"https://{_HOST}/go?next=https://{_HOST}/x"
    scoped = _scoped_lab()
    counting = _CountingScanner()
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FixedSource("a", [url]), _FixedSource("b", [url])],
        scanner=counting,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=3,
    )
    # Two sources emitted the same URL; the shared seen-set collapsed it to one.
    assert counting.calls == [(url, "next")]


# --- interactive scope promotion (Spec E3) ----------------------------------


class _HostGraph:
    """An offline host-aware fetcher: ``"host/path" -> HTML``, recording fetches."""

    def __init__(self, pages: Mapping[str, str]) -> None:
        self.pages = dict(pages)
        self.seen: list[str] = []

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        from urllib.parse import urlsplit

        self.seen.append(url)
        parts = urlsplit(url)
        key = f"{parts.hostname}{parts.path or '/'}"
        return ProbeResponse(status_code=200, headers={}, text=self.pages.get(key, ""))


async def test_promotion_widens_scope_and_feeds_the_new_host() -> None:
    from redirectible.engine.pipeline import Stat
    from redirectible.engine.scope import LiveScope

    # trusted.com links an in-scope candidate and two off-scope hosts. Only
    # partner.io is promoted; other.io must stay untouched throughout.
    pages = {
        "trusted.com/": (
            '<a href="/go?next=/a">in</a>'
            '<a href="https://partner.io/open?next=/p">promote-me</a>'
            '<a href="https://other.io/leak?next=/o">leave-me</a>'
        ),
        "partner.io/": '<a href="/open?next=/p">self</a>',
        "partner.io/open": "",
    }
    fetcher = _HostGraph(pages)
    sched = ProbeScheduler(fetcher, ProbeConfig(concurrency=8, per_host_interval=0.0))
    live = LiveScope(Scope.resolve(_HOST))
    scoped = ScopedFetcher(sched, live)
    counting = _CountingScanner()

    stats: list[Stat] = []
    shutdown = asyncio.Event()
    promotions: asyncio.Queue[str] = asyncio.Queue()
    offscope_seen = asyncio.Event()

    def on_stat(s: Stat) -> None:
        stats.append(s)
        if s.kind == "offscope" and "partner.io" in s.url:
            offscope_seen.set()

    start = f"https://{_HOST}/"
    run = asyncio.create_task(
        run_hunt_stream(
            scope=live,
            sources=[CrawlSource(scoped, max_depth=3, start_url=start)],
            scanner=counting,
            trusted_base=Origin("https", _HOST),
            scoped=scoped,
            workers=4,
            on_stat=on_stat,
            shutdown=shutdown,
            promotions=promotions,
        )
    )

    # The initial crawl surfaces partner.io off-scope; the run stays open.
    await asyncio.wait_for(offscope_seen.wait(), timeout=5)
    assert not run.done()  # does NOT finish on initial drain -- waits for shutdown

    # Operator promotes partner.io by clicking one of its off-scope URLs.
    promotions.put_nowait("https://partner.io/open?next=/p")

    # Wait until the promoted host's candidate has actually been scanned.
    async def _promoted_scanned() -> None:
        while not any("partner.io" in e for e, _ in counting.calls):
            await asyncio.sleep(0.01)

    await asyncio.wait_for(_promoted_scanned(), timeout=5)

    shutdown.set()
    result = await asyncio.wait_for(run, timeout=5)
    assert result is not None

    kinds = {s.kind for s in stats}
    # Scope was widened and announced.
    assert "scope" in kinds
    widened = next(s for s in stats if s.kind == "scope")
    assert "partner.io" in widened.scope
    # The promoted host's candidate was fed through and scanned.
    scanned_hosts = {_host(e) for e, _ in counting.calls}
    assert "partner.io" in scanned_hosts
    assert _HOST in scanned_hosts
    # The un-promoted off-scope host was never scanned and never fetched.
    assert "other.io" not in scanned_hosts
    assert "other.io" not in {_host(u) for u in fetcher.seen}
    # Both off-scope hosts were surfaced as display-only telemetry.
    offscope_hosts = {_host(s.url) for s in stats if s.kind == "offscope"}
    assert {"partner.io", "other.io"} <= offscope_hosts


async def test_no_promotions_queue_finishes_on_initial_drain() -> None:
    # Spec invariant: with no promotions queue the run terminates on its own when
    # the sources drain -- the shutdown event is never set here.
    url = f"https://{_HOST}/go?next=https://{_HOST}/x"
    scoped = _scoped_lab()
    counting = _CountingScanner()
    result = await asyncio.wait_for(
        run_hunt_stream(
            scope=Scope.resolve(_HOST),
            sources=[_FixedSource("a", [url])],
            scanner=counting,
            trusted_base=Origin("https", _HOST),
            scoped=scoped,
            workers=3,
        ),
        timeout=5,
    )
    assert counting.calls == [(url, "next")]
    assert result.recon.candidates >= 1


def _host(url: str) -> str | None:
    from urllib.parse import urlsplit

    return urlsplit(url).hostname


# --- backpressure -----------------------------------------------------------


class _Gap:
    produced = 0
    scanned = 0
    peak = 0


class _FloodSource:
    """Emits many distinct candidate URLs as fast as the queues will take them.

    Each URL has a distinct (non-numeric) path segment so none dedup away. At
    each yield it records how far production has run ahead of scanning, so a
    bounded pipeline shows a small peak gap and an unbounded one shows ~N.
    """

    key = "flood"

    def __init__(self, n: int, gap: _Gap) -> None:
        self._n = n
        self._gap = gap

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        for i in range(self._n):
            self._gap.produced += 1
            self._gap.peak = max(self._gap.peak, self._gap.produced - self._gap.scanned)
            yield f"https://{_HOST}/s{i}/go?next=/x"


class _SlowScanner:
    """A scanner that takes its time, to let production outrun it if it can."""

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


async def test_backpressure_keeps_queues_bounded() -> None:
    gap = _Gap()
    n = 40
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FloodSource(n, gap)],
        scanner=_SlowScanner(gap, delay=0.01),
        trusted_base=Origin("https", _HOST),
        scoped=_scoped_lab(),
        workers=1,
        queue_size=1,
    )
    assert gap.scanned == n  # everything was eventually tested
    # With bounded queues the producer cannot run far ahead of the scanner; an
    # unbounded pipeline would show a peak near n. A handful of in-flight slots
    # (the four queues + one item inside each of the four workers) is the cap.
    assert gap.peak <= 12, f"production ran {gap.peak} ahead; backpressure failed"


# --- one shared rate limit for discovery and scanning -----------------------


class _CountingFetcher:
    """Counts every fetch that passes through it."""

    def __init__(self, inner: Fetcher) -> None:
        self.inner = inner
        self.count = 0

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        self.count += 1
        return await self.inner.fetch(url, headers, method=method, body=body)


class _FetchingScanner:
    """Scans by making a few fetches through the fetcher it shares with crawl."""

    def __init__(self, fetcher: Fetcher, per_candidate: int = 8) -> None:
        self._fetcher = fetcher
        self._per = per_candidate

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        for _ in range(self._per):
            await self._fetcher.fetch(entry)
        return []


async def test_one_shared_limiter_governs_crawl_and_scan() -> None:
    rate = 50.0
    burst = 5.0
    counting = _CountingFetcher(AsgiFetcher(create_app()))
    limiter = HostRateLimiter(rate, burst=burst)
    scoped = ScopedFetcher(RateLimitedFetcher(counting, limiter), Scope.resolve(_HOST))

    start = time.monotonic()
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[CrawlSource(scoped, max_depth=1, start_url=f"https://{_HOST}/")],
        scanner=_FetchingScanner(scoped, per_candidate=20),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=4,
        queue_size=8,
    )
    elapsed = time.monotonic() - start

    # Crawl fetches and scan fetches both passed through the one limiter.
    assert counting.count > burst, "need fetches past the burst to prove throttling"
    # Token-bucket guarantee: in any elapsed time T the aggregate number of
    # fetches to one host is at most burst + rate*T. That one bound holding over
    # crawl + scan combined is exactly what "one shared budget" means. (A short
    # run's *average* rate looks higher only because the burst is front-loaded.)
    assert counting.count - burst <= rate * elapsed * 1.25, (
        f"{counting.count} fetches in {elapsed:.2f}s exceeds burst + rate*t"
    )
    # And it genuinely throttled -- near-instant would mean no shared limiter.
    assert elapsed >= (counting.count - burst) / rate * 0.7


# --- graceful shutdown ------------------------------------------------------


class _EndlessSource:
    """Keeps emitting in-scope candidate URLs until the pipeline stops pulling."""

    key = "endless"

    def __init__(self, delay: float = 0.02) -> None:
        self._delay = delay

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        i = 0
        while True:
            yield f"https://{_HOST}/s{i}/go?next=/x"
            i += 1
            await asyncio.sleep(self._delay)


async def test_shutdown_drains_cleanly_into_valid_partial_results() -> None:
    gap = _Gap()  # reuse as a simple scanned counter
    shutdown = asyncio.Event()
    scoped = _scoped_lab()

    async def trip() -> None:
        await asyncio.sleep(0.2)
        shutdown.set()

    class _TinyScanner:
        async def scan_param(
            self,
            entry: str,
            param: str | None,
            trusted_base: Origin,
            *,
            headers: dict[str, str] | None = None,
            synthetic: bool = False,
        ) -> list[Finding]:
            gap.scanned += 1
            return []

    result, _ = await asyncio.gather(
        run_hunt_stream(
            scope=Scope.resolve(_HOST),
            sources=[_EndlessSource()],
            scanner=_TinyScanner(),
            trusted_base=Origin("https", _HOST),
            scoped=scoped,
            workers=2,
            queue_size=4,
            shutdown=shutdown,
        ),
        trip(),
    )

    # It returned a well-formed result rather than hanging on the endless source.
    assert isinstance(result.findings, tuple)
    assert result.recon.discovered >= 0
    # Shutdown stopped discovery early -- nowhere near the unbounded count.
    assert result.recon.discovered < 500
    # Recon accounting stayed consistent through the drain.
    assert result.recon.candidates <= result.recon.discovered
    assert result.recon.scope_dropped == 0


async def test_shutdown_before_start_yields_empty_run() -> None:
    shutdown = asyncio.Event()
    shutdown.set()
    scoped = _scoped_lab()
    result = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_EndlessSource()],
        scanner=_CountingScanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        shutdown=shutdown,
    )
    assert result.findings == ()
    assert result.recon.candidates == 0


# --- a buggy/hostile source still cannot escape scope -----------------------


class _RogueSource:
    key = "rogue"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        yield f"https://{_HOST}/go?next=/legit"
        yield "https://evil.example/x?next=/y"
        yield "https://trusted.com.evil.com/z?url=/a"


async def test_scope_gate_drops_offscope_in_stream() -> None:
    counting = _CountingScanner()
    scoped = _scoped_lab()
    result = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_RogueSource()],
        scanner=counting,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )
    assert result.recon.scope_dropped == 2
    assert result.recon.discovered == 1
    assert counting.calls == [(f"https://{_HOST}/go?next=/legit", "next")]
    assert not any("evil" in entry for entry, _ in counting.calls)


async def test_on_stat_is_pure_telemetry_and_is_emitted() -> None:
    # Attaching the on_stat telemetry callback must not change which findings
    # the stream produces (it is read-only wiring), and it must actually emit
    # per-source counts and the discovery->candidate->scan funnel.
    from redirectible.engine.pipeline import Stat

    plain_scoped = _scoped_lab()
    without = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(plain_scoped),
        scanner=_scanner(plain_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=plain_scoped,
        workers=4,
        queue_size=8,
    )

    stats: list[Stat] = []
    teled_scoped = _scoped_lab()
    with_stats = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(teled_scoped),
        scanner=_scanner(teled_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=teled_scoped,
        workers=4,
        queue_size=8,
        on_stat=stats.append,
    )

    plain = {_vuln_identity(f) for f in without.findings if f.confirmed}
    teled = {_vuln_identity(f) for f in with_stats.findings if f.confirmed}
    assert plain and teled == plain  # identical findings with or without telemetry

    # The lab references off-scope hosts, so off-scope telemetry is emitted too
    # (display-only -- those URLs never become candidates or findings, which the
    # findings-equivalence assertion above confirms).
    kinds = {s.kind for s in stats}
    assert {"source", "funnel", "url", "offscope"} <= kinds
    assert {"reference", "crawl", "classification", "scan"} <= kinds
    # Per-source counts cover every active source.
    sourced = {s.source for s in stats if s.kind == "source"}
    assert {"crawl", "sitemap", "js"} <= sourced
    # The funnel only ever moves forward: discovered >= candidates >= scanning.
    funnels = [s for s in stats if s.kind == "funnel"]
    assert funnels, "expected funnel telemetry"
    last = funnels[-1]
    assert last.discovered >= last.candidates >= last.scanning >= 0
    # Each discovered in-scope URL is also emitted once as a live url event,
    # carrying the URL and the source that found it.
    url_stats = [s for s in stats if s.kind == "url"]
    assert url_stats, "expected per-URL discovery telemetry"
    assert all(s.url and s.source for s in url_stats)
    assert all(_HOST in s.url for s in url_stats)
    # One url event per discovered URL (deduped, in-scope) -- never more.
    assert len(url_stats) == last.discovered


# --- active fuzz (CP2) ------------------------------------------------------


class _SynthRecordingScanner:
    """Records every (entry, param, synthetic) it is asked to scan; finds nothing."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None, bool]] = []

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        self.calls.append((entry, param, synthetic))
        return []


async def _run_fixed(
    urls: list[str],
    scanner: ParamScanner,
    *,
    fuzz: FuzzConfig | None = None,
    workers: int = 2,
) -> None:
    scoped = _scoped_lab()
    await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FixedSource("a", urls)],
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=workers,
        fuzz=fuzz,
    )


async def test_fuzz_off_scans_only_observed_params() -> None:
    # A paramless endpoint yields no real candidate, so nothing is scanned.
    rec = _SynthRecordingScanner()
    await _run_fixed([f"https://{_HOST}/go"], rec)
    assert rec.calls == []


async def test_fuzz_off_is_equivalent_to_no_fuzz_arg() -> None:
    url = f"https://{_HOST}/p?next=/x"
    a = _SynthRecordingScanner()
    b = _SynthRecordingScanner()
    await _run_fixed([url], a)  # no fuzz arg
    await _run_fixed([url], b, fuzz=FuzzConfig(enabled=False))
    assert a.calls == b.calls == [(url, "next", False)]
    assert all(syn is False for _, _, syn in a.calls)


async def test_fuzz_on_synthesizes_and_scans_paramless_endpoint() -> None:
    rec = _SynthRecordingScanner()
    cfg = FuzzConfig(enabled=True, synth_params=("next", "redirect_uri"))
    await _run_fixed([f"https://{_HOST}/go"], rec, fuzz=cfg)
    params = {(p, syn) for _, p, syn in rec.calls}
    # endpoint-only (param=None) + one per synth param, all flagged synthetic.
    assert (None, True) in params
    assert ("next", True) in params
    assert ("redirect_uri", True) in params
    assert all(syn for _, _, syn in rec.calls)


async def test_fuzz_does_not_resynthesize_an_observed_param() -> None:
    rec = _SynthRecordingScanner()
    cfg = FuzzConfig(enabled=True, synth_params=("next", "url"))
    url = f"https://{_HOST}/go?next=/x"
    await _run_fixed([url], rec, fuzz=cfg)
    # The real ?next= is scanned once (synthetic=False); no synthetic "next".
    assert (url, "next", False) in rec.calls
    assert ("next", True) not in {(p, syn) for _, p, syn in rec.calls}
    # "url" was never observed, so it is synthesized.
    assert ("url", True) in {(p, syn) for _, p, syn in rec.calls}


async def test_fuzz_real_candidates_scanned_before_synthetic() -> None:
    rec = _SynthRecordingScanner()
    cfg = FuzzConfig(enabled=True, synth_params=("redirect_uri",))
    url = f"https://{_HOST}/p?next=/x"
    await _run_fixed([url], rec, fuzz=cfg, workers=1)
    synthetic_flags = [syn for _, _, syn in rec.calls]
    # One worker drains the priority queue in order: the real one is first.
    assert synthetic_flags[0] is False
    assert any(synthetic_flags[1:])


async def test_fuzz_recon_reports_synth_count_separately() -> None:
    scoped = _scoped_lab()
    cfg = FuzzConfig(enabled=True, synth_params=("next", "url"))
    result = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_FixedSource("a", [f"https://{_HOST}/go"])],
        scanner=_SynthRecordingScanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        fuzz=cfg,
    )
    assert result.recon.candidates == 0  # no observed redirect params
    assert result.recon.synth_candidates >= 2  # param=None + 2 names (minus none)


async def test_fuzz_max_endpoints_caps_distinct_templates() -> None:
    rec = _SynthRecordingScanner()
    cfg = FuzzConfig(enabled=True, synth_params=(), max_endpoints=1)
    urls = [f"https://{_HOST}/a", f"https://{_HOST}/b"]
    await _run_fixed(urls, rec, fuzz=cfg)
    # Only one endpoint synthesized (param=None each); the other is skipped.
    assert len([c for c in rec.calls if c[2]]) == 1


async def test_fuzz_stream_batch_recon_agree_on_lab() -> None:
    cfg = FuzzConfig(enabled=True)
    batch_scoped = _scoped_lab()
    batch = await run_hunt(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(batch_scoped),
        scanner=_scanner(batch_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=batch_scoped,
        fuzz=cfg,
    )
    stream_scoped = _scoped_lab()
    stream = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=_active_sources(stream_scoped),
        scanner=_scanner(stream_scoped),
        trusted_base=Origin("https", _HOST),
        scoped=stream_scoped,
        fuzz=cfg,
    )
    # Every real confirmed finding still agrees; fuzz only adds synthetic scans.
    batch_confirmed = {_vuln_identity(f) for f in batch.findings if f.confirmed}
    stream_confirmed = {_vuln_identity(f) for f in stream.findings if f.confirmed}
    assert batch_confirmed <= stream_confirmed or stream_confirmed <= batch_confirmed
    assert batch.recon.candidates == stream.recon.candidates
    assert batch.recon.synth_candidates > 0
    assert stream.recon.synth_candidates > 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
