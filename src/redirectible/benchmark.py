"""Benchmark harness: score the engine against the ground-truth lab.

Reads the lab :data:`MANIFEST` (ground truth), runs the full engine against
*every* endpoint (canary local, no browser), and computes the headline numbers:
recall, false positives (which must be zero), precision, a per-confidence-tier
breakdown, a per-validator-idiom table, and the total requests sent to the
target (an efficiency figure). Output is deterministic -- the per-endpoint
verdicts and all counts are stable across runs (only the one-time nonce *values*
vary, and those are never recorded) -- so a committed ``results.json`` and the
README table can be regenerated and diffed.

The lab is our own 34-endpoint corpus; that is stated plainly in the README.
The value here is reproducibility, a transparent method, and the zero-false-
positive guarantee, not a number measured against someone else's benchmark.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .canary.sink import create_sink_app
from .detect import ProbeResponse
from .differential.origin import Origin
from .discovery.synth import FuzzConfig, synthesize_candidates
from .engine.finding import Finding
from .engine.probe import AsgiFetcher, Fetcher, ProbeConfig, ProbeScheduler
from .engine.scanner import Scanner, ScanTarget
from .engine.verify import Tier
from .lab.app import create_app
from .lab.manifest import (
    CANARY_HOST,
    CANARY_IP,
    FUZZ_MANIFEST,
    MANIFEST,
)

#: The origin the lab's validators are written to trust.
TRUSTED_BASE = Origin("https", "trusted.com", None)
_LAB_AUTHORITY = "lab.test"
#: Confirmed == the finding climbed at least to L2 (a followed chain reaching
#: the attacker origin). L0/L1 are detections, not confirmations.
CONFIRMED_TIER = Tier.L2_CHAIN


class _CountingFetcher:
    """Wrap a fetcher and count how many requests actually go through it."""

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


@dataclass(frozen=True)
class EndpointResult:
    """One lab endpoint's ground-truth label and the engine's verdict on it."""

    path: str
    param: str | None
    expected: str  # "vuln" | "safe"
    validator: str | None
    bypass_class: str
    sink_type: str
    confirmed: bool  # engine reached >= L2 on this endpoint
    detected: bool  # engine emitted any finding at all (L0+)
    tier: str  # highest tier reached, or "-" if no finding
    severity: str | None


@dataclass(frozen=True)
class ValidatorRow:
    """Per-validator-idiom recall (vulnerable endpoints only)."""

    validator: str
    vuln_endpoints: int
    confirmed: int
    best_tier: str


@dataclass
class BenchmarkResult:
    """The full scored outcome; dumped verbatim to ``results.json``."""

    total_endpoints: int
    vuln_total: int
    safe_total: int
    vuln_confirmed: int
    recall: float
    false_positives: int  # confirmed (L2+) findings on a /safe/ endpoint
    safe_findings_any_tier: int  # any finding at all on a /safe/ endpoint
    precision: float
    per_tier: dict[str, int]
    by_validator: list[ValidatorRow]
    target_requests: int
    canary_requests: int
    endpoints: list[EndpointResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True when the zero-false-positive guarantee holds."""
        return self.false_positives == 0 and self.safe_findings_any_tier == 0


def _targets() -> list[ScanTarget]:
    out: list[ScanTarget] = []
    for e in MANIFEST:
        headers = (
            {e.requires_header[0]: e.requires_header[1]} if e.requires_header else None
        )
        out.append(
            ScanTarget(f"http://{_LAB_AUTHORITY}{e.path}", e.param, TRUSTED_BASE, headers)
        )
    return out


def _index_findings(findings: list[Finding]) -> dict[tuple[str, str | None], Finding]:
    index: dict[tuple[str, str | None], Finding] = {}
    for f in findings:
        index[(urlsplit(f.target).path, f.param)] = f
    return index


async def run_benchmark() -> BenchmarkResult:
    """Run the engine against the whole lab and score it. Deterministic."""
    no_delay = ProbeConfig(per_host_interval=0.0)
    lab = _CountingFetcher(
        ProbeScheduler(AsgiFetcher(create_app(), _LAB_AUTHORITY), no_delay)
    )
    canary = _CountingFetcher(
        ProbeScheduler(AsgiFetcher(create_sink_app(), "canary"), no_delay)
    )
    scanner = Scanner(
        lab_fetcher=lab, canary_host=CANARY_HOST, canary_fetcher=canary, canary_ip=CANARY_IP
    )
    findings = await scanner.scan(_targets())
    index = _index_findings(findings)

    endpoints: list[EndpointResult] = []
    for e in sorted(MANIFEST, key=lambda x: x.path):
        f = index.get((e.path, e.param))
        confirmed = f is not None and f.confidence_tier >= CONFIRMED_TIER
        endpoints.append(
            EndpointResult(
                path=e.path,
                param=e.param,
                expected=e.expected,
                validator=e.validator,
                bypass_class=e.bypass_class,
                sink_type=e.sink_type,
                confirmed=confirmed,
                detected=f is not None,
                tier=f.confidence_tier.name if f is not None else "-",
                severity=f.severity.name if f is not None else None,
            )
        )

    vuln = [r for r in endpoints if r.expected == "vuln"]
    safe = [r for r in endpoints if r.expected == "safe"]
    vuln_confirmed = sum(1 for r in vuln if r.confirmed)
    false_positives = sum(1 for r in safe if r.confirmed)
    safe_any = sum(1 for r in safe if r.detected)
    all_confirmed = sum(1 for r in endpoints if r.confirmed)
    recall = vuln_confirmed / len(vuln) if vuln else 0.0
    precision = vuln_confirmed / all_confirmed if all_confirmed else 1.0

    per_tier: dict[str, int] = {}
    for r in endpoints:
        if r.detected:
            per_tier[r.tier] = per_tier.get(r.tier, 0) + 1

    by_validator = _by_validator(vuln)

    return BenchmarkResult(
        total_endpoints=len(endpoints),
        vuln_total=len(vuln),
        safe_total=len(safe),
        vuln_confirmed=vuln_confirmed,
        recall=round(recall, 4),
        false_positives=false_positives,
        safe_findings_any_tier=safe_any,
        precision=round(precision, 4),
        per_tier=per_tier,
        by_validator=by_validator,
        target_requests=lab.count,
        canary_requests=canary.count,
        endpoints=endpoints,
    )


def _by_validator(vuln: list[EndpointResult]) -> list[ValidatorRow]:
    groups: dict[str, list[EndpointResult]] = {}
    for r in vuln:
        key = r.validator or "(none)"
        groups.setdefault(key, []).append(r)
    rows: list[ValidatorRow] = []
    order = [t.name for t in Tier]
    for validator in sorted(groups):
        members = groups[validator]
        confirmed_members = [m for m in members if m.confirmed]
        best = "-"
        if confirmed_members:
            best = max((m.tier for m in confirmed_members), key=order.index)
        rows.append(
            ValidatorRow(
                validator=validator,
                vuln_endpoints=len(members),
                confirmed=len(confirmed_members),
                best_tier=best,
            )
        )
    return rows


# --- fuzz-mode benchmark (Step 9) -------------------------------------------


@dataclass(frozen=True)
class FuzzEndpointResult:
    """One fuzz-only lab endpoint's label and the engine's verdict under fuzz."""

    path: str
    expected: str  # "vuln" | "safe"
    bypass_class: str
    confirmed: bool  # engine reached >= L2 via a *synthesized* candidate
    detected: bool  # engine emitted any finding at all (L0+)
    tier: str


@dataclass
class FuzzBenchmarkResult:
    """Scored outcome of active-fuzz against the fuzz-only lab endpoints.

    These endpoints are paramless as discovered, so the default pipeline scans
    none of them. This benchmark drives them the way a real hunt would: it
    synthesizes candidate params for the bare endpoints (the exact
    :func:`synthesize_candidates` the hunt uses) and scans those. The claims are
    symmetric with the default gate: every fuzz-only vulnerable endpoint is
    confirmed, and no fuzz-only safe decoy produces a finding at any tier.
    """

    vuln_total: int
    vuln_confirmed: int
    safe_total: int
    false_positives: int  # confirmed (L2+) on a safe decoy
    safe_findings_any_tier: int  # any finding at all on a safe decoy
    synth_candidates: int  # synthetic candidates scanned
    endpoints: list[FuzzEndpointResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True when the mode finds every new vuln and stays silent on decoys."""
        return (
            self.vuln_confirmed == self.vuln_total
            and self.false_positives == 0
            and self.safe_findings_any_tier == 0
        )


def _fuzz_targets() -> list[ScanTarget]:
    """Synthesize candidates for the bare fuzz-only endpoints, as a hunt does.

    Each endpoint is handed to :func:`synthesize_candidates` by its *bare*
    discovered URL (no redirect-shaped query param), exactly as the crawler would
    surface it; the returned synthetic candidates become scan targets. The
    endpoint-only (``param=None``) candidates unlock the path/header surfaces and
    the injected named params unlock the query surface -- nothing hand-picks the
    winning param.
    """
    urls = [f"http://{_LAB_AUTHORITY}{e.path}" for e in FUZZ_MANIFEST]
    candidates = synthesize_candidates(urls, FuzzConfig(enabled=True))
    return [
        ScanTarget(c.url, c.param, TRUSTED_BASE, None, synthetic=True) for c in candidates
    ]


async def run_fuzz_benchmark() -> FuzzBenchmarkResult:
    """Run active-fuzz against the fuzz-only lab endpoints and score it."""
    no_delay = ProbeConfig(per_host_interval=0.0)
    lab = ProbeScheduler(AsgiFetcher(create_app(), _LAB_AUTHORITY), no_delay)
    canary = ProbeScheduler(AsgiFetcher(create_sink_app(), "canary"), no_delay)
    scanner = Scanner(
        lab_fetcher=lab, canary_host=CANARY_HOST, canary_fetcher=canary, canary_ip=CANARY_IP
    )
    targets = _fuzz_targets()
    findings = await scanner.scan(targets)

    # A finding counts for an endpoint when it landed on that endpoint's path.
    # Every finding here came from a synthesized candidate (synthetic=True).
    best: dict[str, Finding] = {}
    for f in findings:
        path = urlsplit(f.target).path
        prev = best.get(path)
        if prev is None or f.confidence_tier > prev.confidence_tier:
            best[path] = f

    def _match(endpoint_path: str) -> Finding | None:
        for path, found in best.items():
            if path == endpoint_path or path.startswith(f"{endpoint_path}/"):
                return found
        return None

    endpoints: list[FuzzEndpointResult] = []
    for e in sorted(FUZZ_MANIFEST, key=lambda x: x.path):
        hit = _match(e.path)
        confirmed = hit is not None and hit.confidence_tier >= CONFIRMED_TIER
        endpoints.append(
            FuzzEndpointResult(
                path=e.path,
                expected=e.expected,
                bypass_class=e.bypass_class,
                confirmed=confirmed,
                detected=hit is not None,
                tier=hit.confidence_tier.name if hit is not None else "-",
            )
        )

    vuln = [r for r in endpoints if r.expected == "vuln"]
    safe = [r for r in endpoints if r.expected == "safe"]
    return FuzzBenchmarkResult(
        vuln_total=len(vuln),
        vuln_confirmed=sum(1 for r in vuln if r.confirmed),
        safe_total=len(safe),
        false_positives=sum(1 for r in safe if r.confirmed),
        safe_findings_any_tier=sum(1 for r in safe if r.detected),
        synth_candidates=len(targets),
        endpoints=endpoints,
    )


# --- serialization ----------------------------------------------------------


def result_to_dict(result: BenchmarkResult) -> dict[str, object]:
    data = asdict(result)
    return data


def result_to_json(result: BenchmarkResult) -> str:
    return json.dumps(result_to_dict(result), indent=2, sort_keys=True)


def result_to_markdown(result: BenchmarkResult) -> str:
    """Render the headline + per-validator tables the README embeds."""
    tiers = ["L4_OOB_PROVEN", "L3_BROWSER", "L2_CHAIN", "L1_HEADER", "L0_CANDIDATE"]
    tier_cells = " · ".join(
        f"{t.split('_')[0]}: {result.per_tier.get(t, 0)}" for t in tiers if result.per_tier.get(t)
    )
    lines = [
        f"_Results on a self-authored {result.total_endpoints}-endpoint ground-truth "
        f"lab ({result.vuln_total} vulnerable, {result.safe_total} safe)._",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Recall (confirmed L2+ / vulnerable) | **{result.vuln_confirmed}/{result.vuln_total} "
        f"= {result.recall:.0%}** |",
        f"| False positives (confirmed on safe) | **{result.false_positives}** |",
        f"| Findings on any safe endpoint | **{result.safe_findings_any_tier}** |",
        f"| Precision | **{result.precision:.0%}** |",
        f"| Confidence tiers | {tier_cells} |",
        f"| Requests sent to target | {result.target_requests} |",
        "",
        "| Validator idiom | Vuln endpoints | Confirmed | Best tier |",
        "| --- | --- | --- | --- |",
    ]
    for row in result.by_validator:
        lines.append(
            f"| `{row.validator}` | {row.vuln_endpoints} | {row.confirmed} | {row.best_tier} |"
        )
    return "\n".join(lines) + "\n"


def write_results(result: BenchmarkResult, out_dir: Path) -> tuple[Path, Path]:
    """Write ``results.json`` and ``summary.md``; return both paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "summary.md"
    json_path.write_text(result_to_json(result) + "\n", encoding="utf-8")
    md_path.write_text(result_to_markdown(result), encoding="utf-8")
    return json_path, md_path
