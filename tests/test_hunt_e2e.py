"""End-to-end hunt against the local lab, entirely offline.

The hunt discovers lab endpoints (sitemap + crawl + JS), filters to redirect
candidates, scans them through the real engine, and produces confirmed findings
-- with no external network at all. A second test proves the scope lock: a
source that yields off-scope and lookalike URLs has them dropped before anything
is scanned, and the scanner never contacts an off-scope host.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from redirectible.canary.sink import create_sink_app
from redirectible.differential.origin import Origin
from redirectible.discovery.active import CrawlSource, JsMineSource, SitemapSource
from redirectible.discovery.synth import FuzzConfig
from redirectible.discovery.url_source import UrlSource
from redirectible.engine.hunt import run_hunt
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner
from redirectible.engine.scope import Scope, ScopedFetcher, ScopeView, ScopeViolation
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST

_HOST = "trusted.com"


def _scoped_lab() -> ScopedFetcher:
    sched = ProbeScheduler(
        AsgiFetcher(create_app()), ProbeConfig(concurrency=8, per_host_interval=0.0)
    )
    return ScopedFetcher(sched, Scope.resolve(_HOST))


def _scanner() -> Scanner:
    return Scanner(
        lab_fetcher=_scoped_lab(),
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


async def test_offline_hunt_against_lab_produces_confirmed_findings() -> None:
    scope = Scope.resolve(_HOST)
    scoped = _scoped_lab()
    scanner = Scanner(
        lab_fetcher=scoped,
        canary_host=CANARY_HOST,
        canary_fetcher=AsgiFetcher(create_sink_app(), "canary"),
        canary_base="http://canary",
    )
    result = await run_hunt(
        scope=scope,
        sources=_active_sources(scoped),
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )

    assert result.recon.discovered > 0
    assert result.recon.candidates > 0
    # One command did recon -> filter -> scan and confirmed real open redirects.
    confirmed = [f for f in result.findings if f.confirmed]
    assert confirmed, "expected at least one confirmed finding from the lab"
    confirmed_entries = " ".join(f.target for f in confirmed)
    assert "/vuln/startswith" in confirmed_entries

    # Nothing off-scope anywhere in the pipeline.
    everywhere = (
        [c.url for c in result.candidates]
        + [f.target for f in result.findings]
    )
    assert not any("evil.example" in u for u in everywhere)
    assert all("trusted.com" in c.url for c in result.candidates)


async def test_default_hunt_never_synthesizes_or_touches_fuzz_endpoints() -> None:
    # Fuzz off (the default): the bare /fuzz/* endpoints are discovered but never
    # become candidates, so none is scanned -- the default pipeline is unchanged.
    scope = Scope.resolve(_HOST)
    scoped = _scoped_lab()
    result = await run_hunt(
        scope=scope,
        sources=_active_sources(scoped),
        scanner=_scanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )
    assert result.recon.synth_candidates == 0
    assert not any("/fuzz/" in c.url for c in result.candidates)
    assert not any("/fuzz/" in f.target for f in result.findings)


async def test_fuzz_hunt_confirms_paramless_endpoints_and_spares_decoys() -> None:
    # Fuzz on: discovery finds the paramless /fuzz/* endpoints, synthesis injects
    # candidate params, and the engine confirms the three vulnerable sinks (query,
    # path, header) while the safe decoys stay silent.
    scope = Scope.resolve(_HOST)
    scoped = _scoped_lab()
    result = await run_hunt(
        scope=scope,
        sources=_active_sources(scoped),
        scanner=_scanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        fuzz=FuzzConfig(enabled=True),
    )

    assert result.recon.synth_candidates > 0
    # Every synthetic finding is flagged injected, and every candidate stayed
    # in scope (synthesis runs after the scope gate).
    assert all("trusted.com" in c.url for c in result.candidates)
    confirmed = [f for f in result.findings if f.confirmed]
    fuzz_confirmed = {
        f.target.split("/fuzz/", 1)[1].split("/")[0].split("?")[0]
        for f in confirmed
        if "/fuzz/" in f.target
    }
    assert {"query_sink", "path_sink", "header_sink"} <= fuzz_confirmed
    # Every /fuzz/ finding is honestly labelled scanner-introduced.
    assert all(f.synthetic for f in result.findings if "/fuzz/" in f.target)
    # The safe decoys never produce a finding at any tier.
    assert not any("/fuzz/safe_" in f.target for f in result.findings)


class _RogueSource:
    """A source that ignores scope and yields off-scope + lookalike URLs.

    Stands in for a buggy or hostile discovery source, to prove the orchestrator
    never trusts a source: its off-scope URLs must be dropped centrally before
    any are scanned.
    """

    key = "rogue"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        yield "https://trusted.com/go?next=/legit"  # in-scope, should survive
        yield "https://evil.example/phish?next=/x"  # off-scope
        yield "https://bbc.com.evil.com/x?redirect_uri=/cb"  # lookalike, off-scope
        yield "https://trusted.com.evil.com/y?url=/z"  # lookalike, off-scope


async def test_scope_lock_drops_seeded_offscope_before_scanning() -> None:
    scope = Scope.resolve(_HOST)
    scoped = _scoped_lab()
    result = await run_hunt(
        scope=scope,
        sources=[_RogueSource()],
        scanner=_scanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )
    # Three of the four seeded URLs were off-scope and dropped at the gate.
    assert result.recon.scope_dropped == 3
    assert result.recon.discovered == 1
    # Only the in-scope URL became a candidate; no lookalike slipped through.
    assert [c.url for c in result.candidates] == ["https://trusted.com/go?next=/legit"]
    assert not any("evil.example" in c.url for c in result.candidates)
    # The scanner only ever touched the in-scope host.
    assert all(event.host == "trusted.com" for event in scoped.log)
    assert scoped.refusals == []


async def test_scope_gate_is_the_backstop_for_a_direct_offscope_fetch() -> None:
    scoped = _scoped_lab()
    with pytest.raises(ScopeViolation):
        await scoped.fetch("https://evil.example/anything")


async def test_orchestrator_reports_per_source_counts() -> None:
    # The orchestrator runs whatever source list it is given and reports a
    # per-source count; which sources get built is the CLI's job (tested there).
    scope = Scope.resolve(_HOST)
    scoped = _scoped_lab()
    result = await run_hunt(
        scope=scope,
        sources=[SitemapSource(scoped, start_url=f"https://{_HOST}/")],
        scanner=_scanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
    )
    assert [s.key for s in result.recon.sources] == ["sitemap"]
    assert result.recon.sources[0].urls >= 3
