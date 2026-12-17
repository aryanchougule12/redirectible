"""Hunt orchestrator: discovery -> scope filter -> candidate filter -> scan.

One batch pass. Discovery sources (passive archives + active crawl/sitemap/js)
run concurrently; every URL they yield is already in-scope (each source drops
off-scope URLs itself, and the active sources fetch through a scope-locked
fetcher as a backstop). The union is filtered to redirect candidates, template-
deduplicated, ranked (auth/SSO first), then handed to the existing scanner. The
same scope-locked, rate-limited fetcher drives both active discovery and the
scan, so one token bucket governs everything that touches the target host.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ..differential.origin import Origin
from ..discovery.filter import Candidate, rank_candidates, select_candidates_with_stats
from ..discovery.synth import FuzzConfig, synthesize_candidates
from ..discovery.url_source import SourceError, UrlSource
from .finding import Finding
from .probe import ProbeError
from .scanner import Scanner, ScanTarget
from .scope import Scope, ScopedFetcher

ProgressFn = Callable[[str], None]

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SourceCount:
    """How many in-scope URLs one discovery source produced (or why it failed)."""

    key: str
    urls: int
    error: str | None = None


@dataclass(frozen=True)
class ReconSummary:
    """The discovery picture that precedes the findings table."""

    scope: str
    sources: tuple[SourceCount, ...]
    discovered: int
    candidates: int
    qualifying: int
    scope_dropped: int
    scope_refusals: int
    #: Synthetic (active-fuzz) candidates appended after the real ones. 0 when
    #: fuzz mode is off, so the recon of a normal hunt is unchanged.
    synth_candidates: int = 0
    #: Candidates the scanner could not reach (transport failures). Counted, not
    #: crashed on; surfaced as "N unreachable (skipped)".
    unreachable: int = 0

    @property
    def dedup_ratio(self) -> float:
        """Fraction of qualifying (url, param) pairs removed by template dedup."""
        if self.qualifying <= 0:
            return 0.0
        return 1.0 - (self.candidates / self.qualifying)


@dataclass(frozen=True)
class HuntResult:
    """Everything one hunt produced: recon picture, candidates, findings."""

    recon: ReconSummary
    candidates: tuple[Candidate, ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class _SourceOutput:
    key: str
    urls: list[str]
    error: str | None


async def _drain(source: UrlSource, scope: Scope) -> _SourceOutput:
    """Collect one source's URLs, turning a source failure into a noted zero."""
    collected: list[str] = []
    try:
        async for url in source.urls(scope):
            collected.append(url)
    except (SourceError, ProbeError) as exc:
        return _SourceOutput(source.key, collected, str(exc))
    except Exception as exc:  # noqa: BLE001 - discovery source must not abort the hunt
        # One flaky source (a parser blowing up, an SDK quirk) is recorded as a
        # zeroed source so the rest of discovery proceeds. This broad catch is
        # sanctioned ONLY here, around a source's own iterator -- never around
        # scan/verify logic, where an unexpected error is a bug that must surface.
        _log.warning("discovery source %s failed: %s", source.key, exc, exc_info=True)
        return _SourceOutput(source.key, collected, f"unexpected: {exc}")
    return _SourceOutput(source.key, collected, None)


def _noop(_message: str) -> None:
    return None


async def run_hunt(
    *,
    scope: Scope,
    sources: Sequence[UrlSource],
    scanner: Scanner,
    trusted_base: Origin,
    scoped: ScopedFetcher,
    max_candidates: int | None = None,
    fuzz: FuzzConfig | None = None,
    progress: ProgressFn | None = None,
) -> HuntResult:
    """Discover, scope-filter, candidate-filter, scan — and summarise the recon."""
    emit = progress or _noop
    fuzz = fuzz or FuzzConfig()

    outputs = await asyncio.gather(*(_drain(source, scope) for source in sources))

    # Union in source order, first occurrence wins (deterministic).
    union: dict[str, None] = {}
    counts: list[SourceCount] = []
    for output in outputs:
        for url in output.urls:
            union.setdefault(url, None)
        counts.append(SourceCount(output.key, len(output.urls), output.error))
        note = f" ({output.error})" if output.error else ""
        emit(f"{output.key}: {len(output.urls)} in-scope URL(s){note}")

    # Central scope gate: the hard invariant. Every URL from every source must
    # pass this before anything touches the network for testing -- even if a
    # source already filtered, we never trust that here.
    discovered = [url for url in union if scope.allows(url)]
    scope_dropped = len(union) - len(discovered)
    if scope_dropped:
        emit(f"scope lock dropped {scope_dropped} off-scope URL(s) before testing")
    emit(f"discovered {len(discovered)} unique in-scope URL(s)")

    candidates, qualifying = select_candidates_with_stats(discovered)
    if max_candidates is not None and len(candidates) > max_candidates:
        candidates = candidates[:max_candidates]
    real_count = len(candidates)
    emit(f"{real_count} candidate(s) after filter + dedup")

    synth: list[Candidate] = []
    if fuzz.enabled:
        synth = synthesize_candidates(discovered, fuzz, candidates)
        candidates = rank_candidates([*candidates, *synth])
        emit(f"active-fuzz synthesized {len(synth)} candidate(s)")

    targets = [
        ScanTarget(c.url, c.param, trusted_base, synthetic=c.synthetic)
        for c in candidates
    ]
    emit(f"scanning {len(targets)} candidate(s)")
    findings = await scanner.scan(targets)
    # The unreachable count is surfaced once, in the recon summary (render_recon),
    # so both the batch and streaming paths report it the same single way.
    emit(f"{len(findings)} finding(s), {sum(1 for f in findings if f.confirmed)} confirmed")

    recon = ReconSummary(
        scope=scope.describe(),
        sources=tuple(counts),
        discovered=len(discovered),
        candidates=real_count,
        qualifying=qualifying,
        scope_dropped=scope_dropped,
        scope_refusals=len(scoped.refusals),
        synth_candidates=len(synth),
        unreachable=scanner.unreachable,
    )
    return HuntResult(recon=recon, candidates=tuple(candidates), findings=tuple(findings))
