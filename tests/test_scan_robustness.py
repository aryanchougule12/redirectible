"""Scan & discovery robustness: one bad candidate or source must never crash a run.

These tests pin the error-handling contract introduced for IP/fuzz targets but
that applies to every hunt:

* a transport failure on one candidate is counted and skipped, not fatal
  (``Scanner.scan`` and the streaming ``scan_worker``);
* a genuine bug (a non-transport exception) still propagates, so real defects
  are never swallowed;
* ``httpx.InvalidURL`` -- which is *not* an ``httpx.HTTPError`` subclass --
  becomes a retriable ``TransportProbeError`` rather than escaping uncaught;
* a discovery source that blows up unexpectedly is recorded as a zeroed source
  and the rest of discovery proceeds.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import cast

import httpx
import pytest

from redirectible.differential.origin import Origin
from redirectible.engine.finding import Finding, Severity
from redirectible.engine.hunt import _drain, _SourceOutput
from redirectible.engine.pipeline import ParamScanner, run_hunt_stream
from redirectible.engine.probe import (
    AsgiFetcher,
    Fetcher,
    HttpxFetcher,
    ProbeConfig,
    ProbeScheduler,
    TransportProbeError,
)
from redirectible.engine.scanner import Scanner, ScanTarget
from redirectible.engine.scope import Scope, ScopedFetcher, ScopeView
from redirectible.engine.verify import Tier
from redirectible.lab.app import create_app

_HOST = "trusted.com"


def _finding(entry: str) -> Finding:
    return Finding(
        target=entry,
        param="next",
        payload="https://evil.example/",
        confidence_tier=Tier.L2_CHAIN,
        severity=Severity.HIGH,
    )


class _NullFetcher:
    """Satisfies the Fetcher protocol; never actually called in these tests."""

    async def fetch(
        self,
        url: str,
        headers: object = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> object:
        raise AssertionError("fetch should not be called")


class _FlakyScanner(Scanner):
    """A Scanner whose scan_param fails on command, so we drive scan()'s guard.

    * entries containing ``unreachable`` raise a transport error (expected, skip);
    * entries containing ``boom`` raise ValueError (a real bug, must propagate);
    * anything else yields one finding.
    """

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        if "unreachable" in entry:
            raise TransportProbeError("simulated connect reset")
        if "boom" in entry:
            raise ValueError("a genuine bug in verification")
        return [_finding(entry)]


def _flaky_scanner() -> _FlakyScanner:
    return _FlakyScanner(lab_fetcher=cast(Fetcher, _NullFetcher()), canary_host="canary")


def _target(path: str) -> ScanTarget:
    return ScanTarget(
        entry=f"https://{_HOST}/{path}", param="next", trusted_base=Origin("https", _HOST)
    )


# --- CP1: Scanner.scan ------------------------------------------------------


async def test_scan_skips_unreachable_targets_and_counts() -> None:
    scanner = _flaky_scanner()
    targets = [_target("good-a"), _target("unreachable-x"), _target("good-b")]

    findings = await scanner.scan(targets)

    # The run completed; both reachable targets produced findings.
    assert {f.target for f in findings} == {
        f"https://{_HOST}/good-a",
        f"https://{_HOST}/good-b",
    }
    # The one transport failure was counted, not raised.
    assert scanner.unreachable == 1


async def test_scan_reports_zero_unreachable_when_all_reachable() -> None:
    scanner = _flaky_scanner()
    findings = await scanner.scan([_target("good-a"), _target("good-b")])
    assert len(findings) == 2
    assert scanner.unreachable == 0


async def test_scan_propagates_a_real_bug() -> None:
    scanner = _flaky_scanner()
    with pytest.raises(ValueError, match="genuine bug"):
        await scanner.scan([_target("good-a"), _target("boom-here")])


# --- CP2: httpx.InvalidURL is caught ---------------------------------------


class _RaisingClient:
    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    async def request(self, *args: object, **kwargs: object) -> object:
        raise self._exc


async def test_invalid_url_becomes_transport_probe_error() -> None:
    # httpx.InvalidURL is NOT an httpx.HTTPError subclass, so the widened catch
    # is what keeps a malformed candidate URL from crashing the scan.
    fetcher = HttpxFetcher(client=cast(httpx.AsyncClient, _RaisingClient(httpx.InvalidURL("bad"))))
    with pytest.raises(TransportProbeError):
        await fetcher.fetch("http://whatever/")


async def test_non_httpx_error_still_propagates_from_fetcher() -> None:
    fetcher = HttpxFetcher(client=cast(httpx.AsyncClient, _RaisingClient(KeyError("real bug"))))
    with pytest.raises(KeyError):
        await fetcher.fetch("http://whatever/")


# --- CP3: a flaky discovery source can't abort the hunt ---------------------


@dataclass
class _ListSource:
    key: str
    items: list[str] = field(default_factory=list)

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        for url in self.items:
            yield url


@dataclass
class _ExplodingSource:
    key: str = "boom"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        if False:  # pragma: no cover - make this an async generator
            yield ""
        raise RuntimeError("source SDK blew up")


async def test_drain_records_unexpected_source_error_as_zero() -> None:
    out: _SourceOutput = await _drain(_ExplodingSource(), Scope.resolve(_HOST))
    assert out.key == "boom"
    assert out.urls == []
    assert out.error is not None and "unexpected" in out.error


def _scoped_lab() -> ScopedFetcher:
    sched = ProbeScheduler(
        AsgiFetcher(create_app()), ProbeConfig(concurrency=8, per_host_interval=0.0)
    )
    return ScopedFetcher(sched, Scope.resolve(_HOST))


class _CandScanner:
    """A ParamScanner that fails on 'dead' candidates and finds on the rest."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        self.seen.append(entry)
        if "dead" in entry:
            raise TransportProbeError("simulated connect reset")
        return [_finding(entry)]


async def test_stream_survives_flaky_source_and_unreachable_candidate() -> None:
    good = _ListSource(
        "list",
        [
            f"https://{_HOST}/alive?next=https://evil.example/",
            f"https://{_HOST}/dead?next=https://evil.example/",
        ],
    )
    scanner = _CandScanner()
    result = await run_hunt_stream(
        scope=Scope.resolve(_HOST),
        sources=[_ExplodingSource(), good],
        scanner=cast(ParamScanner, scanner),
        trusted_base=Origin("https", _HOST),
        scoped=_scoped_lab(),
        workers=2,
    )

    # Discovery continued past the exploding source, which is a zeroed, noted source.
    flaky = next(s for s in result.recon.sources if s.key == "boom")
    assert flaky.urls == 0 and flaky.error is not None

    # The reachable candidate produced a finding; the dead one was counted, not fatal.
    assert any("/alive" in f.target for f in result.findings)
    assert not any("/dead" in f.target for f in result.findings)
    assert result.recon.unreachable == 1
