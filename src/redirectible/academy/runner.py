"""Drive Redirectible's scan engine against the Academy and export a scorecard.

For each catalogued case the runner builds the exact injection surface the
Academy route uses, points the engine's canary at the Academy's attacker sink
(``localhost:8183``), runs the real controls + L0-L4 ladder + double-confirm,
and records what the engine *actually confirmed*. Nothing here consults the
case's expected label. The output is the Academy evaluator's JSON interchange
format (``{case_id, classification}``), ready for ``redirect-academy evaluate``.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import urlencode, urlsplit

import httpx

from ..differential.origin import Origin
from ..engine.inject import Injection
from ..engine.probe import HttpxFetcher, ProbeConfig, ProbeScheduler
from ..engine.scanner import Scanner
from ..engine.verify import BrowserCheck, Tier
from .browser import confirm_browser_cases
from .catalogue import (
    ATTACKER_SERVICE,
    CATALOGUE,
    DEFAULT_SERVICE_ORIGINS,
    SINK_LANDING_PATH,
    AcademyCase,
    service_origin,
)


@dataclass
class AcademyRunConfig:
    """Where the Academy services live and how to scan them."""

    service_origins: dict[str, str] = field(default_factory=dict)
    browser_enabled: bool = False
    concurrency: int = 8
    #: Only scan these case_ids (None = all).
    only: tuple[str, ...] | None = None
    #: Injected into the engine for browser-profile confirmation (Phase 2).
    browser_check: BrowserCheck | None = None

    def origin(self, service: str) -> str:
        return service_origin(service, self.service_origins)


@dataclass
class CaseResult:
    """One case's observed outcome (classification is engine-produced)."""

    case_id: str
    expected: str
    classification: str | None  # "confirmed" | "candidate" | None (not found)
    tier: str | None = None
    payload: str | None = None
    surface: str | None = None
    browser_required: bool = False
    error: str | None = None


def _injection_for(case: AcademyCase) -> Injection:
    # The catalogue stores surface fields as plain strings; the Injection model
    # types them as Literals. Casting keeps the catalogue readable while the
    # Injection constructor still validates the values at runtime.
    return Injection(
        location=cast("Any", case.location),
        method=case.method,
        header=case.header,
        cookie=case.cookie,
        behavior=cast("Any", case.behavior),
        header_kind=cast("Any", case.header_kind),
        value_template=case.value_template,
    )


def _entry_url(case: AcademyCase, cfg: AcademyRunConfig) -> str:
    base = cfg.origin(case.service).rstrip("/")
    url = base + case.path
    if case.base_query:
        url += "?" + urlencode(dict(case.base_query))
    return url


def _trusted_base(case: AcademyCase, cfg: AcademyRunConfig) -> Origin:
    parts = urlsplit(cfg.origin(case.trusted or case.service))
    return Origin(parts.scheme, parts.hostname or "localhost", parts.port)


async def _scan_case(scanner: Scanner, case: AcademyCase, cfg: AcademyRunConfig) -> CaseResult:
    injection = _injection_for(case)
    entry = _entry_url(case, cfg)
    trusted_base = _trusted_base(case, cfg)
    try:
        findings = await scanner.scan_injection(entry, case.param, trusted_base, injection)
    except Exception as exc:  # noqa: BLE001 - one bad case must not abort the run
        return CaseResult(
            case.case_id,
            case.expected,
            None,
            browser_required=case.browser_required,
            error=f"{type(exc).__name__}: {exc}",
        )
    if not findings:
        return CaseResult(case.case_id, case.expected, None, browser_required=case.browser_required)
    best = findings[0]
    confirmed = best.confidence_tier >= Tier.L2_CHAIN
    return CaseResult(
        case_id=case.case_id,
        expected=case.expected,
        classification="confirmed" if confirmed else "candidate",
        tier=best.confidence_tier.name,
        payload=best.payload,
        surface=best.surface or best.injection,
        browser_required=case.browser_required,
    )


async def run_academy(cfg: AcademyRunConfig) -> list[CaseResult]:
    """Scan every catalogued case and return per-case results.

    HTTP-only by default. Browser-required cases are still probed; in HTTP-only
    the Academy evaluator will mark them ``not_evaluated``. A browser profile
    (Phase 2) injects a ``browser_check`` to confirm them.
    """
    cases = [c for c in CATALOGUE if cfg.only is None or c.case_id in cfg.only]
    sink_origin = cfg.origin(ATTACKER_SERVICE)
    # The sink binds loopback, so an IPv4-literal payload (numeric-IP bypass)
    # canonicalises to this address; declare it so those shapes confirm.
    sink_host = urlsplit(sink_origin).hostname or "localhost"
    sink_ip = "127.0.0.1" if sink_host == "localhost" else None
    # trust_env=False: talk to the loopback lab directly, never via a proxy.
    async with httpx.AsyncClient(follow_redirects=False, timeout=10.0, trust_env=False) as client:
        fetcher = ProbeScheduler(
            HttpxFetcher(client), ProbeConfig(per_host_interval=0.0, concurrency=cfg.concurrency)
        )
        scanner = Scanner(
            lab_fetcher=fetcher,
            canary_host=sink_host,
            canary_fetcher=None,  # L2 (origin-crossing) is the confirmation bar; no OOB sink
            canary_base=sink_origin,  # carries the attacker port (8183)
            canary_ip=sink_ip,
            browser_check=cfg.browser_check,
            landing_paths=(SINK_LANDING_PATH,),
        )
        sem = asyncio.Semaphore(cfg.concurrency)

        async def _one(case: AcademyCase) -> CaseResult:
            async with sem:
                return await _scan_case(scanner, case, cfg)

        results = list(await asyncio.gather(*(_one(c) for c in cases)))

    if cfg.browser_enabled:
        await _overlay_browser(results, cases, cfg)
    return results


async def _overlay_browser(
    results: list[CaseResult], cases: list[AcademyCase], cfg: AcademyRunConfig
) -> None:
    """Confirm client-side cases in a real browser and overlay the verdicts.

    Only cases whose differential needs a browser are driven here. A browser
    confirmation upgrades the case to ``confirmed``; anything the browser does
    not cross-navigate is left as the HTTP ladder saw it (normally nothing),
    which keeps safe twins from being promoted.
    """
    browser_cases = [c for c in cases if c.group != "http"]
    if not browser_cases:
        return
    origins = {**DEFAULT_SERVICE_ORIGINS, **cfg.service_origins}
    outcomes = await confirm_browser_cases(browser_cases, origins)
    by_id = {r.case_id: r for r in results}
    for case in browser_cases:
        outcome = outcomes.get(case.case_id)
        if outcome is None or not outcome.confirmed:
            continue
        r = by_id[case.case_id]
        r.classification = "confirmed"
        r.tier = "L3_BROWSER"
        r.surface = f"browser:{case.group}"
        r.payload = outcome.detail
        r.error = None


def export_payload(
    results: list[CaseResult], *, run_id: str, browser_enabled: bool
) -> dict[str, Any]:
    """Build the Academy evaluator's JSON interchange object from results."""
    findings = [
        {
            "case_id": r.case_id,
            "classification": r.classification,
            "evidence": f"tier={r.tier};surface={r.surface};payload={r.payload}",
        }
        for r in results
        if r.classification is not None
    ]
    return {
        "tool": "Redirectible",
        "run_id": run_id,
        "profile": "browser" if browser_enabled else "http-only",
        "browser_enabled": browser_enabled,
        "findings": findings,
    }
