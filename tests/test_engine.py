"""Step 4 end-to-end engine tests, all offline against the lab + canary sink.

Every vulnerable lab endpoint must produce a finding at its expected confidence
tier; every safe endpoint must stay silent (the Step 3 zero-false-positive
guarantee, now enforced through the whole engine); the canary must independently
observe an L4 probe's nonce; the controls must suppress the catch-all and a
deliberately misfiring detector; and a dangerous-scheme sink must stay a candidate
until a browser confirms a per-probe DOM execution marker. L3 (Playwright) degrades to SKIPPED
when Chromium is unavailable, which is the documented fallback.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from redirectible.canary.sink import create_sink_app, mint_nonce
from redirectible.detect.surfaces import ProbeResponse, extract_targets
from redirectible.differential.browser import resolve_navigation
from redirectible.differential.origin import Origin
from redirectible.engine.browser_verify import browser_check
from redirectible.engine.canary_payload import nonce_payloads
from redirectible.engine.chain import StopReason, resolve_chain
from redirectible.engine.controls import baseline_control, negative_control
from redirectible.engine.finding import Finding, Severity
from redirectible.engine.inject import QUERY, ProbeRequest
from redirectible.engine.probe import AsgiFetcher, Fetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner, _candidates_for
from redirectible.engine.verify import (
    BrowserCheck,
    BrowserResult,
    L3Outcome,
    Tier,
    verify,
)
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST, CANARY_IP, MANIFEST, LabEndpoint

TRUSTED_BASE = Origin("https", "trusted.com", None)
LAB_AUTHORITY = "lab.test"

#: Ground-truth tier each endpoint should reach without enabling Playwright.
#: L4 is tested separately with a browser stub that emits a genuine canary hit.
EXPECTED_TIER: dict[str, Tier] = {
    "/vuln/startswith": Tier.L2_CHAIN,
    "/vuln/substring": Tier.L2_CHAIN,
    "/vuln/regex_subdomain": Tier.L2_CHAIN,
    "/vuln/decode_once": Tier.L2_CHAIN,
    "/vuln/denylist_double_slash": Tier.L2_CHAIN,
    "/vuln/denylist_protocol": Tier.L2_CHAIN,
    "/vuln/denylist_http_prefix": Tier.L2_CHAIN,
    "/vuln/sink_location": Tier.L2_CHAIN,
    "/vuln/sink_refresh": Tier.L2_CHAIN,
    "/vuln/sink_meta": Tier.L2_CHAIN,
    "/vuln/sink_chain_3hop": Tier.L2_CHAIN,
    "/vuln/sink_authed": Tier.L2_CHAIN,
    # Authority-suffix idioms admit no clean nonce path: computed, not observed.
    "/vuln/netloc_endswith": Tier.L2_CHAIN,
    "/vuln/hostname_endswith": Tier.L2_CHAIN,
    # JS sink: a browser is needed to follow it, so only the entry surface fires.
    "/vuln/sink_js": Tier.L1_HEADER,
    # JS sink: browser-truth candidate only; script execution needs marker proof.
    "/vuln/sink_dangerous": Tier.L1_HEADER,
    # Without a real browser, nonce-bearing payloads are confirmed by the
    # static redirect chain (L2); canary observation is tested separately.
    "/vuln/path_redirect": Tier.L2_CHAIN,
    "/vuln/post_redirect": Tier.L2_CHAIN,
    "/vuln/hpp_last": Tier.L2_CHAIN,
    "/vuln/array_param": Tier.L2_CHAIN,
    "/vuln/header_xfh": Tier.L2_CHAIN,
    # Part 3 payload families are statically confirmed at L2 in this no-browser
    # benchmark; L4 requires a real browser to hit the canary.
    "/vuln/ip_numeric": Tier.L2_CHAIN,
    "/vuln/unicode_denylist": Tier.L2_CHAIN,
    "/vuln/oauth_authorize": Tier.L2_CHAIN,
    # Part 5 path-relative backslash differential is statically confirmed at L2.
    "/vuln/relative_path_backslash": Tier.L2_CHAIN,
}


def _headers(e: LabEndpoint) -> dict[str, str] | None:
    return {e.requires_header[0]: e.requires_header[1]} if e.requires_header else None


def _entry(e: LabEndpoint) -> str:
    return f"http://{LAB_AUTHORITY}{e.path}"


def _lab_fetcher() -> Fetcher:
    return ProbeScheduler(
        AsgiFetcher(create_app(), LAB_AUTHORITY), ProbeConfig(per_host_interval=0.0)
    )


def _canary_fetcher(log_path: Path | None = None) -> Fetcher:
    return ProbeScheduler(
        AsgiFetcher(create_sink_app(log_path), "canary"), ProbeConfig(per_host_interval=0.0)
    )


def _scanner(
    canary: Fetcher | None = None, browser: BrowserCheck | None = None
) -> Scanner:
    return Scanner(
        lab_fetcher=_lab_fetcher(),
        canary_host=CANARY_HOST,
        canary_ip=CANARY_IP,
        canary_fetcher=canary if canary is not None else _canary_fetcher(),
        browser_check=browser,
    )


def _simulated_browser_check(canary: Fetcher) -> BrowserCheck:
    """Simulate the browser boundary for deterministic offline proof tests.

    The production verifier never sends a hit to the canary. This test-only
    browser follows the target's redirect chain and performs the final request,
    exactly as a browser navigation would.
    """

    async def check(request: ProbeRequest) -> BrowserResult:
        chain = await resolve_chain(
            _lab_fetcher(), request.url, headers=request.headers
        )
        final = chain.final_origin
        if chain.stop_reason != StopReason.OFF_SITE or final is None:
            return BrowserResult(L3Outcome.FAILED, final_host=final.host if final else None)
        if final.host not in {CANARY_HOST, CANARY_IP}:
            return BrowserResult(L3Outcome.FAILED, final_host=final.host)
        last = chain.hops[-1]
        assert last.target is not None
        _, path = resolve_navigation(last.target, last.url)
        await canary.fetch(
            f"http://canary{path}",
            {"referer": last.url, "user-agent": "redirectible-test-browser"},
        )
        return BrowserResult(L3Outcome.PASSED, final_host=final.host, detail=last.target)

    return check


def _simulated_script_browser_check(
    canary: Fetcher,
) -> tuple[BrowserCheck, list[str]]:
    """Test-only browser stub that requires the reflected marker statement."""
    normal_browser = _simulated_browser_check(canary)
    observed_markers: list[str] = []

    async def check(request: ProbeRequest) -> BrowserResult:
        marker = request.script_marker
        if marker is None:
            return await normal_browser(request)
        observed_markers.append(marker)
        response = await _lab_fetcher().fetch(
            request.url,
            request.headers or None,
            method=request.method,
            body=request.body,
        )
        attribute_codes = ",".join(
            str(ord(character)) for character in "data-redirectible-executed"
        )
        marker_codes = ",".join(str(ord(character)) for character in marker)
        marker_statement = (
            "document.documentElement.setAttribute("
            f"String.fromCharCode({attribute_codes}),"
            f"String.fromCharCode({marker_codes}))"
        )
        if "location.href" in response.text and marker_statement in response.text:
            return BrowserResult(
                L3Outcome.PASSED,
                final_host=LAB_AUTHORITY,
                detail="test browser observed the unique reflected execution marker",
                script_executed=True,
            )
        return BrowserResult(
            L3Outcome.FAILED,
            final_host=LAB_AUTHORITY,
            detail="execution marker was not present in the JS navigation sink",
        )

    return check, observed_markers


def _endpoint(path: str) -> LabEndpoint:
    return next(e for e in MANIFEST if e.path == path)


VULN_PATHS = [e.path for e in MANIFEST if e.expected == "vuln"]
SAFE_PATHS = [e.path for e in MANIFEST if e.expected == "safe"]


def test_browser_required_pack_candidates_are_marked_for_l3() -> None:
    candidates = _candidates_for(
        QUERY,
        TRUSTED_BASE,
        CANARY_HOST,
        payload_packs=("whatwg-control-strip",),
    )
    research_candidates = [
        candidate
        for candidate in candidates
        if CANARY_HOST in candidate.payload
        and ("\t" in candidate.payload or "\n" in candidate.payload)
    ]
    assert research_candidates
    assert all(candidate.requires_browser for candidate in research_candidates)


def test_browser_navigation_pack_uses_execution_marker_candidate() -> None:
    candidates = _candidates_for(
        QUERY,
        TRUSTED_BASE,
        CANARY_HOST,
        payload_packs=("browser-navigation",),
    )
    javascript_candidates = [
        candidate for candidate in candidates if candidate.script_marker is not None
    ]
    assert javascript_candidates
    assert all(candidate.requires_browser for candidate in javascript_candidates)
    assert all(candidate.payload.startswith("javascript:") for candidate in javascript_candidates)


def test_non_script_browser_pack_does_not_gate_baseline_marker_candidate() -> None:
    candidates = _candidates_for(
        QUERY,
        TRUSTED_BASE,
        CANARY_HOST,
        payload_packs=("canonicalization",),
    )
    marker_candidates = [
        candidate for candidate in candidates if candidate.script_marker is not None
    ]
    assert marker_candidates
    assert all(not candidate.requires_browser for candidate in marker_candidates)


def test_script_marker_payload_is_fully_extracted_from_js_sink() -> None:
    candidate = next(
        item
        for item in _candidates_for(QUERY, TRUSTED_BASE, CANARY_HOST)
        if item.script_marker is not None
    )
    response = ProbeResponse(
        status_code=200,
        headers={},
        text=f'<script>location.href = "{candidate.payload}"</script>',
    )
    targets = extract_targets(response)
    assert targets
    assert targets[0].target == candidate.payload
    assert "'" not in candidate.payload and '"' not in candidate.payload


# --- every vulnerable endpoint fires at its expected tier -------------------

@pytest.mark.parametrize("path", VULN_PATHS)
async def test_vuln_endpoint_detected_at_expected_tier(path: str) -> None:
    e = _endpoint(path)
    findings = await _scanner().scan_param(_entry(e), e.param, TRUSTED_BASE, headers=_headers(e))
    assert findings, f"{path} produced no finding"
    f = findings[0]
    assert f.confidence_tier == EXPECTED_TIER[path], (
        f"{path}: tier {f.confidence_tier.name}, expected {EXPECTED_TIER[path].name}"
    )
    assert f.target == _entry(e)
    assert f.param == e.param


# --- the zero-false-positive guarantee, end to end -------------------------

@pytest.mark.parametrize("path", SAFE_PATHS)
async def test_safe_endpoint_yields_no_finding(path: str) -> None:
    e = _endpoint(path)
    findings = await _scanner().scan_param(_entry(e), e.param, TRUSTED_BASE, headers=_headers(e))
    assert findings == [], f"{path} leaked a finding: {[f.confidence_tier.name for f in findings]}"


# --- L4: the canary independently logs the probe's nonce -------------------

async def test_l4_canary_logs_nonce_with_referer(tmp_path: Path) -> None:
    log_path = tmp_path / "canary.jsonl"
    canary = _canary_fetcher(log_path)
    scanner = _scanner(canary=canary, browser=_simulated_browser_check(canary))
    e = _endpoint("/vuln/startswith")
    findings = await scanner.scan_param(_entry(e), e.param, TRUSTED_BASE)
    assert findings
    f = findings[0]
    assert f.confidence_tier == Tier.L4_OOB_PROVEN
    assert f.canary_seen is True
    assert f.canary_nonce is not None

    lines = [json.loads(line) for line in log_path.read_text().splitlines()]
    # The probe mints several nonces (one per shape); the finding names the one
    # that was independently observed. It must appear in the sink's own log.
    match = [h for h in lines if h["nonce"] == f.canary_nonce]
    assert match, f"nonce {f.canary_nonce} not in canary log"
    hit = match[0]
    # The Referer is the exact probe URL that issued the redirect: the lab page
    # plus the attack payload in the param. That provenance is the whole point.
    assert hit["referer"].startswith(f"http://{LAB_AUTHORITY}{e.path}?{e.param}=")
    assert hit["path"] == f"/{f.canary_nonce}"


# --- L3 + L4 end to end; L3 degrades to SKIPPED without a browser ----------

async def test_end_to_end_l3_and_l4() -> None:
    e = _endpoint("/vuln/sink_location")
    nonce = mint_nonce()
    payload = nonce_payloads(CANARY_HOST, nonce, "trusted.com")[0]  # userinfo shape
    canary = _canary_fetcher()
    v = await verify(
        _lab_fetcher(),
        _entry(e),
        e.param,
        payload,
        CANARY_HOST,
        canary_fetcher=canary,
        canary_nonce=nonce,
        browser_check=_simulated_browser_check(canary),
    )
    assert v.reached[Tier.L3_BROWSER]
    assert v.reached[Tier.L4_OOB_PROVEN]
    assert v.canary_seen is True


async def test_httpx_cookie_jar_context_skips_unauthenticated_browser_replay() -> None:
    from redirectible.detect.surfaces import ProbeResponse

    class CookieJarFetcher:
        def __init__(self) -> None:
            self.inner = _lab_fetcher()

        async def fetch(
            self,
            url: str,
            headers: Mapping[str, str] | None = None,
            *,
            method: str = "GET",
            body: bytes | None = None,
        ) -> ProbeResponse:
            response = await self.inner.fetch(url, headers, method=method, body=body)
            return ProbeResponse(
                status_code=response.status_code,
                headers=response.headers,
                text=response.text,
                request_headers={
                    **response.request_headers,
                    "cookie": "session=from-httpx-cookie-jar",
                },
            )

    e = _endpoint("/vuln/sink_location")
    nonce = mint_nonce()
    payload = nonce_payloads(CANARY_HOST, nonce, "trusted.com")[0]
    v = await verify(
        CookieJarFetcher(),
        _entry(e),
        e.param,
        payload,
        CANARY_HOST,
        browser_check=browser_check,
    )
    assert v.l3_outcome is L3Outcome.SKIPPED
    assert not v.reached[Tier.L3_BROWSER]


async def test_browser_verification_receives_post_body_and_headers() -> None:
    from urllib.parse import urlencode

    from redirectible.engine.inject import Injection

    e = _endpoint("/vuln/post_redirect")
    assert e.param is not None
    nonce = mint_nonce()
    payload = nonce_payloads(CANARY_HOST, nonce, "trusted.com")[0]
    captured: list[ProbeRequest] = []

    async def capture_request(request: ProbeRequest) -> BrowserResult:
        captured.append(request)
        return BrowserResult(L3Outcome.SKIPPED, detail="capture-only test callback")

    request_headers = {"x-test-session": "session-marker"}
    await verify(
        _lab_fetcher(),
        _entry(e),
        e.param,
        payload,
        CANARY_HOST,
        browser_check=capture_request,
        headers=request_headers,
        injection=Injection(location="body_form", method="POST"),
    )
    assert len(captured) == 1
    assert captured[0].method == "POST"
    assert captured[0].headers["content-type"] == "application/x-www-form-urlencoded"
    assert captured[0].headers["x-test-session"] == "session-marker"
    assert captured[0].body == urlencode({e.param: payload}).encode()


async def test_l4_is_not_claimed_without_browser_originated_canary_hit() -> None:
    e = _endpoint("/vuln/sink_location")
    nonce = mint_nonce()
    payload = nonce_payloads(CANARY_HOST, nonce, "trusted.com")[0]

    async def claims_landing_but_does_not_fetch(_request: ProbeRequest) -> BrowserResult:
        return BrowserResult(L3Outcome.PASSED, final_host=CANARY_HOST)

    v = await verify(
        _lab_fetcher(), _entry(e), e.param, payload, CANARY_HOST,
        canary_fetcher=_canary_fetcher(), canary_nonce=nonce,
        browser_check=claims_landing_but_does_not_fetch,
    )
    assert v.reached[Tier.L3_BROWSER]
    assert not v.reached[Tier.L4_OOB_PROVEN]
    assert v.canary_seen is False
    assert v.canary_hit is None


async def test_l3_browser_check_skips_without_chromium(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Deterministically simulate "Playwright not importable" so the graceful
    # SKIP path is exercised regardless of whether a Chromium is installed in
    # the environment (and without depending on outbound network reachability).
    import sys
    import types

    empty = types.ModuleType("playwright.async_api")
    monkeypatch.setitem(sys.modules, "playwright.async_api", empty)
    result = await browser_check(ProbeRequest(url="https://example.com"))
    assert result.outcome is L3Outcome.SKIPPED
    assert "playwright not installed" in result.detail


async def test_browser_divergence_flags_a_mismatch_with_the_chain() -> None:
    """When a (stubbed) real browser lands on a different host than the chain
    computed, that divergence is recorded; when it agrees, it is not, and L3
    confirms. Uses a fake BrowserCheck so no Chromium is needed."""
    e = _endpoint("/vuln/sink_location")
    nonce = mint_nonce()
    payload = nonce_payloads(CANARY_HOST, nonce, "trusted.com")[0]  # chain -> canary

    async def lands_elsewhere(_request: ProbeRequest) -> BrowserResult:
        return BrowserResult(L3Outcome.PASSED, final_host="decoy.example")

    async def lands_on_canary(_request: ProbeRequest) -> BrowserResult:
        return BrowserResult(L3Outcome.PASSED, final_host=CANARY_HOST)

    diverged = await verify(
        _lab_fetcher(), _entry(e), e.param, payload, CANARY_HOST,
        canary_fetcher=_canary_fetcher(), canary_nonce=nonce,
        browser_check=lands_elsewhere,
    )
    assert diverged.browser_final_host == "decoy.example"
    assert diverged.browser_divergence is True
    assert not diverged.reached[Tier.L3_BROWSER]  # decoy host != canary

    agreed = await verify(
        _lab_fetcher(), _entry(e), e.param, payload, CANARY_HOST,
        canary_fetcher=_canary_fetcher(), canary_nonce=nonce,
        browser_check=lands_on_canary,
    )
    assert agreed.browser_final_host == CANARY_HOST
    assert agreed.browser_divergence is False
    assert agreed.reached[Tier.L3_BROWSER]


# --- controls --------------------------------------------------------------

async def test_baseline_suppresses_catch_all_offsite() -> None:
    e = _endpoint("/safe/catch_all_offsite")
    result = await baseline_control(_lab_fetcher(), _entry(e), e.param)
    assert result.suppresses
    assert result.verdict.value == "fixed"


async def test_sink_authed_only_confirms_with_session() -> None:
    e = _endpoint("/vuln/sink_authed")
    scanner = _scanner()
    # Without the session header the endpoint exposes no sink: no finding.
    without = await scanner.scan_param(_entry(e), e.param, TRUSTED_BASE)
    assert without == []
    # With the session marker the redirect chain confirms at L2; no browser is attached.
    with_session = await _scanner().scan_param(
        _entry(e), e.param, TRUSTED_BASE, headers=_headers(e)
    )
    assert with_session
    assert with_session[0].confidence_tier == Tier.L2_CHAIN


async def test_sink_dangerous_is_only_a_candidate_without_browser_proof() -> None:
    e = _endpoint("/vuln/sink_dangerous")
    findings = await _scanner().scan_param(_entry(e), e.param, TRUSTED_BASE)
    assert findings
    finding = findings[0]
    assert finding.confidence_tier == Tier.L1_HEADER
    assert finding.surface == "js_sink"
    # The best no-browser result is a separate, L1 JavaScript-navigation
    # redirect candidate; the lower-ranked javascript: marker is not promoted.
    assert finding.dangerous is False
    assert finding.script_execution_candidate is False
    assert finding.script_execution_confirmed is False
    assert finding.severity is Severity.MEDIUM
    assert finding.impact is not None
    assert finding.impact.category.value == "offsite_phishing"
    assert finding.impact.proven is False


async def test_sink_dangerous_requires_a_fresh_browser_execution_marker() -> None:
    e = _endpoint("/vuln/sink_dangerous")
    canary = _canary_fetcher()
    browser, observed_markers = _simulated_script_browser_check(canary)
    findings = await _scanner(canary=canary, browser=browser).scan_param(
        _entry(e), e.param, TRUSTED_BASE
    )
    assert findings
    finding = findings[0]
    assert finding.confidence_tier == Tier.L3_BROWSER
    assert finding.dangerous is True
    assert finding.script_execution_candidate is True
    assert finding.script_execution_confirmed is True
    assert finding.severity is Severity.CRITICAL
    assert finding.impact is not None
    assert finding.impact.category.value == "client_side_exec"
    assert finding.impact.proven is True
    assert finding.reproduced is True
    assert len(observed_markers) >= 2
    assert len(set(observed_markers)) == len(observed_markers)


async def test_oauth_authorize_proves_code_theft() -> None:
    # The weak authorize endpoint mints a code and appends it to the bypassed
    # redirect_uri; the canary sink independently logs ?code= landing on the
    # attacker host, so the impact is proven OAuth code theft, not inferred.
    e = _endpoint("/vuln/oauth_authorize")
    canary = _canary_fetcher()
    findings = await _scanner(
        canary=canary, browser=_simulated_browser_check(canary)
    ).scan_param(_entry(e), e.param, TRUSTED_BASE)
    assert findings
    f = findings[0]
    assert f.confidence_tier == Tier.L4_OOB_PROVEN
    assert f.severity >= Severity.HIGH
    assert f.impact is not None
    assert f.impact.category.value == "oauth_code_theft"
    assert f.impact.proven is True
    assert "code" in f.impact.leaked_params
    # The proof is the canary's own hit log, not the finding's assertion.
    assert f.canary_hit is not None and "code=" in f.canary_hit["query"]


async def test_negative_control_suppresses_misfiring_detector() -> None:
    """A detector that sends even a benign same-site value to the canary is
    caught by the negative control and nothing is reported."""

    Send = Callable[[dict[str, Any]], Awaitable[None]]

    async def misfire_app(scope: dict[str, Any], receive: object, send: Send) -> None:
        assert scope["type"] == "http"
        from urllib.parse import parse_qs

        query = scope.get("query_string", b"").decode()
        user = parse_qs(query).get("u", [""])[0]
        # Always 302 to the canary host, echoing input so it looks input-driven.
        location = f"https://{CANARY_HOST}/landing?u={user}".encode()
        await send(
            {
                "type": "http.response.start",
                "status": 302,
                "headers": [(b"location", location)],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    fetcher = ProbeScheduler(
        AsgiFetcher(misfire_app, LAB_AUTHORITY), ProbeConfig(per_host_interval=0.0)
    )
    entry = f"http://{LAB_AUTHORITY}/misfire"
    # Baseline sees it as input-controlled (echoes the marker)...
    base = await baseline_control(fetcher, entry, "u")
    assert not base.suppresses
    # ...but the negative control catches that a benign same-site value reaches
    # the canary, so the detector is misfiring here.
    assert await negative_control(fetcher, entry, "u", CANARY_HOST) is True
    # The scanner therefore reports nothing.
    scanner = Scanner(
        lab_fetcher=fetcher, canary_host=CANARY_HOST, canary_fetcher=_canary_fetcher()
    )
    assert await scanner.scan_param(entry, "u", TRUSTED_BASE) == []


# --- the scan() aggregator sorts by severity then confidence ---------------

async def test_scan_sorts_by_severity_then_confidence() -> None:
    from redirectible.engine.scanner import ScanTarget

    targets = [
        ScanTarget(_entry(_endpoint(p)), _endpoint(p).param, TRUSTED_BASE, _headers(_endpoint(p)))
        for p in VULN_PATHS
    ]
    findings = await _scanner().scan(targets)
    assert findings
    assert all(isinstance(f, Finding) for f in findings)
    keys = [(int(f.severity), int(f.confidence_tier)) for f in findings]
    assert keys == sorted(keys, reverse=True)
    # Without a browser, a dangerous-scheme reflection cannot become Critical
    # merely because a static JS-sink pattern matched.
    assert all(f.severity is not Severity.CRITICAL for f in findings)
