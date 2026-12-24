"""The L0-L4 verification ladder: how sure are we this redirect is real?

Each probe is assigned the highest tier it can justify. L3 requires a real
browser navigation. L4 additionally requires the browser to reach the canary and
the canary service to independently record the probe's exact nonce. The scanner
never manufactures a canary hit itself.

    L0 CANDIDATE  the param demonstrably feeds a redirect sink (the detected
                  target changes with input, vs a benign sentinel).
    L1 HEADER     a detected surface at the entry point resolves, by
                  browser-truth, to the canary origin.
    L2 CHAIN      following all browser-automatic hops, the final origin is the
                  canary origin.
    L3 BROWSER    a headless browser either landed on the canary origin or
                  observed the probe's unique DOM marker execute in a JS sink.
                  Guarded: unavailable browser => skipped.
    L4 OOB-PROVEN a browser reached the canary and its service independently
                  logged this probe's exact nonce path.

L2 vs L4 is the crucial distinction. L2 is *our* computation: we parsed each
hop and concluded the final origin equals the canary. L4 is an *independent*
observation: after the browser navigation, a separate service recorded a request
at the exact one-time nonce path. This is stronger end-to-end evidence, not a
mathematical guarantee of zero false positives.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any
from urllib.parse import urlencode, urlsplit

from ..detect import extract_targets
from ..differential.browser import resolve_origin
from ..differential.origin import Origin, normalize_host
from .chain import ChainResult, StopReason, resolve_chain
from .inject import QUERY, Injection, ProbeRequest
from .probe import Fetcher


class Tier(IntEnum):
    """Confidence tiers, ordered so ``max`` picks the strongest."""

    L0_CANDIDATE = 0
    L1_HEADER = 1
    L2_CHAIN = 2
    L3_BROWSER = 3
    L4_OOB_PROVEN = 4


class L3Outcome(StrEnum):
    """What happened on the browser rung."""

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_ATTEMPTED = "not_attempted"


@dataclass(frozen=True)
class BrowserResult:
    """Result of a headless-browser navigation."""

    outcome: L3Outcome
    final_host: str | None = None
    detail: str = ""
    #: True only when the supplied per-probe DOM marker was observed after navigation.
    script_executed: bool = False


#: A browser check: navigate the URL, report where it ended up, and verify a
#: supplied local DOM marker when the candidate is a JavaScript-scheme sink.
#: Injected by the scanner so Playwright stays out of the core engine.
BrowserCheck = Callable[[ProbeRequest], Awaitable[BrowserResult]]


@dataclass
class Verification:
    """The full ladder outcome for one probe."""

    tier: Tier
    reached: dict[Tier, bool]
    chain: ChainResult
    l1_surfaces: list[str] = field(default_factory=list)
    l3_outcome: L3Outcome = L3Outcome.NOT_ATTEMPTED
    canary_nonce: str | None = None
    canary_seen: bool = False
    canary_hit: dict[str, Any] | None = None
    final_host: str | None = None
    browser_final_host: str | None = None
    browser_divergence: bool = False
    dangerous: bool = False
    script_executed: bool = False
    notes: str = ""

    @property
    def confirmed(self) -> bool:
        """True once we are at least as sure as L2 (the default report bar)."""
        return self.tier >= Tier.L2_CHAIN


def _build_url(entry: str, param: str | None, value: str) -> str:
    if param is None:
        return entry
    sep = "&" if urlsplit(entry).query else "?"
    return f"{entry}{sep}{urlencode({param: value})}"


def _merge_headers(
    base: dict[str, str] | None, extra: dict[str, str]
) -> dict[str, str] | None:
    """Base headers overlaid with an injection's own headers (or None)."""
    if not base and not extra:
        return None
    return {**(base or {}), **extra}


def _reaches_canary(
    origin: Origin | None,
    canary_host: str,
    canary_ip: str | None = None,
    canary_port: int | None = None,
) -> bool:
    if origin is None:
        return False
    # When the canary is pinned to a specific port (a localhost/IP lab where the
    # trusted and attacker origins share a host and differ only by port), the
    # port must match too -- otherwise a redirect back to the trusted origin on
    # the same host would be mistaken for an attacker hit. With no canary_port
    # (the default, and the engine's own lab) matching stays host-only.
    if canary_port is not None and origin.effective_port != canary_port:
        return False
    if origin.host == normalize_host(canary_host):
        return True
    # IPv4-literal payloads canonicalise to the canary IP, not the canary host.
    return canary_ip is not None and origin.host == normalize_host(canary_ip)


async def verify(
    lab_fetcher: Fetcher,
    entry_url: str,
    param: str | None,
    payload: str,
    canary_host: str,
    *,
    sentinel: str = "https://trusted.com/__redirectible_sentinel__",
    canary_fetcher: Fetcher | None = None,
    canary_nonce: str | None = None,
    canary_base: str = "http://canary",
    canary_ip: str | None = None,
    canary_port: int | None = None,
    browser_check: BrowserCheck | None = None,
    script_marker: str | None = None,
    max_hops: int = 10,
    headers: dict[str, str] | None = None,
    injection: Injection = QUERY,
) -> Verification:
    """Climb the ladder for one (endpoint, param, payload) probe.

    *injection* decides where the payload is placed (query, path, body, header);
    the default rebuilds the original query probe.
    """
    reached: dict[Tier, bool] = dict.fromkeys(Tier, False)

    # --- L0: does the param feed the sink at all? -------------------------
    payload_req = injection.place(entry_url, param, payload)
    payload_url = payload_req.url
    resp_payload = await lab_fetcher.fetch(
        payload_url,
        _merge_headers(headers, payload_req.headers),
        method=payload_req.method,
        body=payload_req.body,
    )
    targets_payload = extract_targets(resp_payload)

    sentinel_req = injection.place(entry_url, param, sentinel)
    resp_sentinel = await lab_fetcher.fetch(
        sentinel_req.url,
        _merge_headers(headers, sentinel_req.headers),
        method=sentinel_req.method,
        body=sentinel_req.body,
    )
    targets_sentinel = extract_targets(resp_sentinel)
    primary_p = targets_payload[0].target if targets_payload else None
    primary_s = targets_sentinel[0].target if targets_sentinel else None
    l0 = primary_p is not None and primary_p != primary_s
    reached[Tier.L0_CANDIDATE] = l0

    # --- L1: does any entry surface resolve (browser-truth) to the canary? -
    l1_surfaces: list[str] = []
    for detected in targets_payload:
        origin = resolve_origin(detected.target, payload_url)
        if _reaches_canary(origin, canary_host, canary_ip, canary_port):
            l1_surfaces.append(detected.surface.value)
    reached[Tier.L1_HEADER] = bool(l1_surfaces)

    # --- L2: follow the chain; final origin == canary? --------------------
    chain = await resolve_chain(
        lab_fetcher, entry_url, param, payload, max_hops, headers, injection=injection
    )
    final = chain.final_origin
    dangerous = final is not None and final.is_dangerous_scheme
    followed = chain.stop_reason == StopReason.OFF_SITE
    reached[Tier.L2_CHAIN] = followed and _reaches_canary(
        final, canary_host, canary_ip, canary_port
    )

    # --- L3: a real browser navigation (optional, guarded) ----------------
    l3_outcome = L3Outcome.NOT_ATTEMPTED
    browser_final_host: str | None = None
    browser_divergence = False
    browser_landed_on_canary = False
    script_executed = False
    if browser_check is not None:
        browser_headers = _merge_headers(headers, payload_req.headers) or {}
        # HTTPX may add authentication/session headers from its cookie jar or
        # configured auth object after the caller's explicit header mapping.
        # Carry those names into the browser request so browser_check can skip
        # an unauthenticated replay rather than silently testing a different
        # session. It deliberately never forwards those values to Chromium.
        sensitive_markers = (
            "authorization",
            "cookie",
            "token",
            "secret",
            "session",
            "api-key",
            "apikey",
            "credential",
        )
        for name, value in resp_payload.request_headers.items():
            if any(marker in name.lower() for marker in sensitive_markers):
                browser_headers[name] = value
        browser_request = ProbeRequest(
            url=payload_req.url,
            method=payload_req.method,
            headers=browser_headers,
            body=payload_req.body,
            script_marker=script_marker,
        )
        result = await browser_check(browser_request)
        l3_outcome = result.outcome
        if result.outcome == L3Outcome.PASSED:
            script_executed = script_marker is not None and result.script_executed
            if result.final_host is not None:
                browser_final_host = normalize_host(result.final_host)
                # A real browser's landing host versus the chain's computed final
                # host: a mismatch is a parser-differential signal. Dangerous
                # schemes such as javascript: have no host to compare.
                if (
                    final is not None
                    and final.host is not None
                    and browser_final_host != final.host
                ):
                    browser_divergence = True
                # A real browser only reports the landing host, not its port, so
                # the port guard from _reaches_canary cannot be applied here; the
                # computed chain origin (which is port-checked at L2) carries the
                # port evidence. Host (and IPv4-literal) match is the browser rung.
                browser_landed_on_canary = (
                    browser_final_host == normalize_host(canary_host)
                    or (
                        canary_ip is not None
                        and browser_final_host == normalize_host(canary_ip)
                    )
                )
            reached[Tier.L3_BROWSER] = browser_landed_on_canary or script_executed

    # --- L4: the browser, not this scanner, must have hit the canary -------
    canary_seen = False
    canary_hit: dict[str, Any] | None = None
    if (
        browser_landed_on_canary
        and canary_fetcher is not None
        and canary_nonce is not None
    ):
        # This is a read-only correlation request. Deliberately do not send the
        # nonce to the catch-all route here: only the browser navigation above
        # is allowed to create the hit used as L4 evidence.
        base = canary_base.rstrip("/")
        hits_resp = await canary_fetcher.fetch(
            _build_url(f"{base}/_hits", "nonce", canary_nonce)
        )
        try:
            body = json.loads(hits_resp.text)
        except json.JSONDecodeError:
            body = {}
        hits = [
            hit for hit in (body.get("hits") or [])
            if hit.get("nonce") == canary_nonce
            and hit.get("path") == f"/{canary_nonce}"
        ]
        if hits:
            canary_hit = hits[-1]
            canary_seen = True
    reached[Tier.L4_OOB_PROVEN] = canary_seen

    tier = max((t for t, ok in reached.items() if ok), default=Tier.L0_CANDIDATE)
    if not any(reached.values()):
        # Nothing fired: not even a candidate. Represent as L0 False via notes.
        tier = Tier.L0_CANDIDATE

    return Verification(
        tier=tier,
        reached=reached,
        chain=chain,
        l1_surfaces=l1_surfaces,
        l3_outcome=l3_outcome,
        canary_nonce=canary_nonce,
        canary_seen=canary_seen,
        canary_hit=canary_hit,
        final_host=final.host if final else None,
        browser_final_host=browser_final_host,
        browser_divergence=browser_divergence,
        dangerous=dangerous,
        script_executed=script_executed,
        notes=chain.stop_reason.value,
    )
