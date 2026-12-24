"""The scan loop: controls -> ranked nonce probes -> ladder -> double-confirm.

``scan_param`` is the heart of the engine. For one (endpoint, param) it runs the
false-positive controls, then probes ranked nonce-bearing payloads so an
independently observed canary hit can be attributed to exactly one probe. It
climbs the L0-L4 ladder for each, keeps the strongest, and
re-verifies every confirmed (L2+) hit with a fresh nonce before emitting it.
Nothing that the baseline suppresses or the negative control flags is reported.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from ..canary.sink import mint_nonce
from ..detect import extract_targets
from ..differential.origin import Origin
from ..differential.panel import DifferentialResult, evaluate
from .canary_payload import crossing_payloads, nonce_payloads
from .chain import ChainResult
from .controls import baseline_control, negative_control
from .finding import ChainHop, Finding, Severity, classify_severity
from .impact import classify_impact
from .inject import QUERY, Injection, extra_injections
from .markers import DEFAULT_MARKERS, Markers
from .probe import Fetcher, ProbeError
from .rank import generate_ranked, generate_ranked_from_packs
from .verify import BrowserCheck, Tier, Verification, verify


@dataclass(frozen=True)
class ScanTarget:
    """One (endpoint, param) to scan, with its in-scope trusted origin."""

    entry: str
    param: str | None
    trusted_base: Origin
    headers: dict[str, str] | None = None
    #: True when the param was injected by active-fuzz, not observed. Carried
    #: onto any finding so reports can label it scanner-introduced.
    synthetic: bool = False


@dataclass(frozen=True)
class Candidate:
    """One payload to probe, with its differential verdict."""

    payload: str
    result: DifferentialResult
    nonce: str | None  # set for canary (L4-capable) payloads
    shape_index: int | None  # index into nonce_payloads, for re-minting
    requires_browser: bool = False
    script_marker: str | None = None


def _script_execution_payload(marker: str) -> str:
    """Return a benign javascript: probe that changes only a local DOM marker."""
    attribute_codes = ",".join(str(ord(char)) for char in "data-redirectible-executed")
    marker_codes = ",".join(str(ord(char)) for char in marker)
    return (
        "javascript:void(document.documentElement.setAttribute("
        f"String.fromCharCode({attribute_codes}),"
        f"String.fromCharCode({marker_codes})))"
    )


def _sort_key(c: Candidate) -> tuple[int, int, int, str]:
    dangerous_rank = 1 if c.result.is_dangerous_scheme else 0
    return (-c.result.disagreement_score, dangerous_rank, len(c.payload), c.payload)


def _finding_strength(findings: list[Finding]) -> tuple[int, int, int]:
    """Rank one injection's result; empty is weakest. Higher wins."""
    if not findings:
        return (-1, -1, -1)
    f = findings[0]
    return (int(f.severity), int(f.confidence_tier), f.disagreement_score)


def _stronger(current: list[Finding], other: list[Finding]) -> list[Finding]:
    """Keep the stronger of two single-finding results; ties keep *current*."""
    return other if _finding_strength(other) > _finding_strength(current) else current


def _build_candidates(
    trusted_base: Origin,
    canary_host: str,
    *,
    canary_ip: str | None = None,
    canary_port: int | None = None,
    max_dangerous: int = 3,
    landing_paths: tuple[str, ...] = (),
) -> list[Candidate]:
    """Canary nonce payloads (one fresh nonce each) plus dangerous-scheme ones.

    When *landing_paths* is set, clean (non-nonce) origin-crossing shapes that
    land on each given path are appended -- for targets that pin the redirect to
    one fixed path on an off-origin authority (see
    :func:`~redirectible.engine.canary_payload.crossing_payloads`). These confirm
    at L2 by origin crossing rather than L4.
    """
    host = trusted_base.host
    if host is None:
        raise ValueError("trusted base must have a host")
    cands: list[Candidate] = []

    # One nonce per shape so an OOB hit maps to exactly one payload.
    probe_nonce = mint_nonce()
    shapes = nonce_payloads(
        canary_host, probe_nonce, host, trusted_base.scheme, canary_ip, canary_port,
        trusted_port=trusted_base.port,
    )
    for i in range(len(shapes)):
        nonce = mint_nonce()
        payload = nonce_payloads(
            canary_host, nonce, host, trusted_base.scheme, canary_ip, canary_port,
            trusted_port=trusted_base.port,
        )[i]
        cands.append(Candidate(payload, evaluate(payload, trusted_base), nonce, i))

    # Dangerous schemes need a browser-specific proof. Replace generic
    # javascript: alert probes with a unique local DOM marker so the browser can
    # confirm execution without dialogs, network beacons or data collection.
    seen = {c.payload for c in cands}
    ranked_dangerous = [
        item
        for item in generate_ranked(
            trusted_base, canary_host, max_candidates=150, depth=1
        )
        if item.result.is_dangerous_scheme and item.payload not in seen
    ]
    javascript_item = next(
        (
            item
            for item in ranked_dangerous
            if urlsplit(item.payload).scheme.lower() == "javascript"
        ),
        None,
    )
    ordered_dangerous = (
        ([javascript_item] if javascript_item is not None else [])
        + [item for item in ranked_dangerous if item is not javascript_item]
    )
    for item in ordered_dangerous[: max(0, max_dangerous)]:
        if urlsplit(item.payload).scheme.lower() == "javascript":
            marker = mint_nonce()
            payload = _script_execution_payload(marker)
            cands.append(
                Candidate(
                    payload,
                    evaluate(payload, trusted_base),
                    None,
                    None,
                    script_marker=marker,
                )
            )
        else:
            cands.append(Candidate(item.payload, item.result, None, None))
        seen.add(item.payload)

    # Clean origin-crossing shapes at caller-pinned paths (fixed-path fixtures).
    for landing_path in landing_paths:
        for payload in crossing_payloads(
            canary_host,
            host,
            trusted_base.scheme,
            canary_port,
            trusted_base.port,
            landing_path,
        ):
            if payload in seen:
                continue
            cands.append(Candidate(payload, evaluate(payload, trusted_base), None, None))
            seen.add(payload)

    cands.sort(key=_sort_key)
    return cands


def _candidates_for(
    injection: Injection,
    trusted_base: Origin,
    canary_host: str,
    canary_ip: str | None = None,
    canary_port: int | None = None,
    payload_packs: tuple[str, ...] = (),
    max_pack_candidates: int = 25,
    landing_paths: tuple[str, ...] = (),
) -> list[Candidate]:
    """Build nonce probes plus any explicitly selected, versioned payload pack.

    Pack values are opt-in and locally generated. Browser-required packs mark
    their candidates so an L2-only parser simulation cannot confirm them.
    """
    # A host-reflecting header sink consumes a bare authority, not a URL. A
    # URL-carrying header (X-Original-URL) or a cookie carries a whole URL, so it
    # uses the normal URL candidate set, like the query surface.
    if injection.location == "header" and injection.header_kind == "host":
        authority = (
            f"{canary_host}:{canary_port}" if canary_port is not None else canary_host
        )
        return [Candidate(authority, evaluate(authority, trusted_base), None, None)]

    candidates = _build_candidates(
        trusted_base, canary_host, canary_ip=canary_ip, canary_port=canary_port,
        landing_paths=landing_paths,
    )
    if payload_packs:
        from ..mutators.packs import (
            payload_packs_require_browser,
            payload_packs_require_script_execution,
        )

        requires_browser = payload_packs_require_browser(payload_packs)
        requires_script_execution = payload_packs_require_script_execution(payload_packs)
        ranked = generate_ranked_from_packs(
            trusted_base,
            canary_host,
            list(payload_packs),
            max_candidates=max_pack_candidates,
            include_unscored=True,
            depth=1,
        )
        # A browser-required pack must gate the generic JavaScript marker too,
        # even when ranking filters its original alert-shaped payload out.
        if requires_script_execution:
            candidates = [
                Candidate(
                    candidate.payload,
                    candidate.result,
                    candidate.nonce,
                    candidate.shape_index,
                    requires_browser=True,
                    script_marker=candidate.script_marker,
                )
                if candidate.script_marker is not None
                else candidate
                for candidate in candidates
            ]
        seen = {candidate.payload for candidate in candidates}
        for item in ranked:
            if urlsplit(item.payload).scheme.lower() == "javascript":
                marker_candidate = next(
                    (candidate for candidate in candidates if candidate.script_marker),
                    None,
                )
                if marker_candidate is None:
                    marker = mint_nonce()
                    payload = _script_execution_payload(marker)
                    candidates.append(
                        Candidate(
                            payload,
                            evaluate(payload, trusted_base),
                            None,
                            None,
                            requires_browser=requires_browser,
                            script_marker=marker,
                        )
                    )
                elif requires_browser and not marker_candidate.requires_browser:
                    candidates = [
                        Candidate(
                            candidate.payload,
                            candidate.result,
                            candidate.nonce,
                            candidate.shape_index,
                            requires_browser=True,
                            script_marker=candidate.script_marker,
                        )
                        if candidate is marker_candidate else candidate
                        for candidate in candidates
                    ]
                seen.add(item.payload)
                continue
            if item.payload in seen:
                if requires_browser:
                    candidates = [
                        Candidate(
                            candidate.payload,
                            candidate.result,
                            candidate.nonce,
                            candidate.shape_index,
                            requires_browser=True,
                            script_marker=candidate.script_marker,
                        )
                        if candidate.payload == item.payload
                        else candidate
                        for candidate in candidates
                    ]
                continue
            candidates.append(
                Candidate(
                    item.payload,
                    item.result,
                    None,
                    None,
                    requires_browser=requires_browser,
                )
            )
            seen.add(item.payload)

    candidates.sort(key=_sort_key)
    return candidates


def _chain_hops(chain: ChainResult) -> list[ChainHop]:
    return [
        ChainHop(
            url=h.url,
            status=h.status,
            surface=h.surface.value if h.surface else None,
            target=h.target,
            resolved_origin=h.resolved_origin.url if h.resolved_origin else None,
        )
        for h in chain.hops
    ]


def _surface_of(v: Verification) -> str | None:
    if v.chain.hops and v.chain.hops[-1].surface is not None:
        return v.chain.hops[-1].surface.value
    if v.l1_surfaces:
        return v.l1_surfaces[0]
    return None


#: Client-side script-navigation sinks. A dangerous-scheme reflection here is
#: only a candidate; the browser must confirm the unique DOM marker before XSS.
_CLIENT_SIDE_SURFACES = {"js_sink"}


def _is_script_sink_candidate(v: Verification) -> bool:
    """A dangerous scheme was reflected into a JS sink; execution is unproven."""
    return v.dangerous and _surface_of(v) in _CLIENT_SIDE_SURFACES


def _is_xss(v: Verification) -> bool:
    """A browser-confirmed dangerous-scheme execution in a client-side sink."""
    return _is_script_sink_candidate(v) and v.script_executed


@dataclass
class Scanner:
    """Drives the lab/target fetcher and (optionally) the canary + browser."""

    lab_fetcher: Fetcher
    canary_host: str
    canary_fetcher: Fetcher | None = None
    canary_base: str = "http://canary"
    #: Dotted-decimal IP the canary also answers for (IPv4-literal family). When
    #: set, IPv4 nonce shapes are tried and a chain landing on it confirms.
    canary_ip: str | None = None
    browser_check: BrowserCheck | None = None
    max_hops: int = 10
    #: Optional named payload packs. Empty preserves the legacy payload set.
    payload_packs: tuple[str, ...] = ()
    #: Per-injection upper bound for explicitly selected pack candidates.
    max_pack_candidates: int = 25
    #: Optional fixed landing paths on the canary authority. When set, clean
    #: origin-crossing shapes landing on each path are added -- for targets that
    #: pin the redirect to one exact off-origin path. Empty = unchanged.
    landing_paths: tuple[str, ...] = ()
    #: Targets dropped during the most recent :meth:`scan` because a transport
    #: failure made them unreachable. Overwritten by each :meth:`scan`; surfaced
    #: in the recon summary so one bad candidate is counted, not crashed on.
    unreachable: int = 0

    def __post_init__(self) -> None:
        from ..mutators.packs import validate_payload_pack_selection

        validate_payload_pack_selection(
            self.payload_packs, browser_enabled=self.browser_check is not None
        )
        if self.max_pack_candidates < 1:
            raise ValueError("max_pack_candidates must be at least 1")

    async def _verify(self, c: Candidate, entry: str, param: str | None,
                      headers: dict[str, str] | None,
                      injection: Injection,
                      markers: Markers = DEFAULT_MARKERS) -> Verification:
        use_canary = self.canary_fetcher is not None and c.nonce is not None
        return await verify(
            self.lab_fetcher,
            entry,
            param,
            c.payload,
            self.canary_host,
            sentinel=markers.sentinel,
            canary_fetcher=self.canary_fetcher if use_canary else None,
            canary_nonce=c.nonce if use_canary else None,
            canary_base=self.canary_base,
            canary_ip=self.canary_ip,
            canary_port=urlsplit(self.canary_base).port,
            browser_check=self.browser_check,
            script_marker=c.script_marker,
            max_hops=self.max_hops,
            headers=headers,
            injection=injection,
        )

    async def _l0_live(
        self, injection: Injection, entry: str, param: str | None,
        headers: dict[str, str] | None,
        markers: Markers = DEFAULT_MARKERS,
    ) -> bool:
        """Cheap two-probe gate: does this injection location feed the sink?

        Probes with two *guard-passing* in-scope markers (not an obviously
        off-site value, which guarded endpoints reject) and asks whether the
        reflected target varies with input -- the same signal the baseline
        control uses, but in two requests. A fixed or ignored surface gives the
        same target twice and is skipped before the full controls + ladder run.
        The default query injection skips this gate (it always runs, unchanged).
        """
        if injection.location == "header" and injection.header_kind == "host":
            marker_a, marker_b = markers.l0_header_markers
        else:
            marker_a, marker_b = markers.l0_url_markers

        async def primary(value: str) -> str | None:
            req = injection.place(entry, param, value)
            merged = {**(headers or {}), **req.headers} or None
            resp = await self.lab_fetcher.fetch(
                req.url, merged, method=req.method, body=req.body
            )
            targets = extract_targets(resp)
            return targets[0].target if targets else None

        ta = await primary(marker_a)
        tb = await primary(marker_b)
        return (ta is not None or tb is not None) and ta != tb

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        """Return findings for one (endpoint, param), across injection surfaces.

        The default query injection always runs (identical to before). Each
        extra surface (HPP/array query, path, POST body, reflected header) runs
        only if a cheap L0 gate shows it feeds the sink. The single strongest
        hit across all surfaces is emitted; ties go to the query injection.

        ``synthetic`` only stamps provenance onto the emitted finding; it changes
        no control, probe, ladder or verification step, so a synthetic scan is
        byte-for-byte the same scan as a real one -- only the label differs.
        """
        markers = Markers.from_origin(trusted_base)
        # The default query surface uses ``single`` behaviour, where hpp_benign
        # is irrelevant, so QUERY is used unchanged; the HPP extra carries the
        # derived benign first value.
        best: list[Finding] = await self._scan_injection(
            QUERY, entry, param, trusted_base, headers, markers
        )
        for injection in extra_injections(markers):
            if injection.needs_param and param is None:
                continue
            if not await self._l0_live(injection, entry, param, headers, markers):
                continue
            found = await self._scan_injection(
                injection, entry, param, trusted_base, headers, markers
            )
            best = _stronger(best, found)
        if synthetic:
            best = [f.model_copy(update={"synthetic": True}) for f in best]
        return best

    async def scan_injection(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        injection: Injection,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        """Run the controls + ladder for one explicit injection surface.

        Unlike :meth:`scan_param` (which tries the query surface plus the cheap
        auto-probed extras), this drives exactly the surface, HTTP method and
        header/cookie the caller names -- the entry point a known target
        catalogue uses to reach, say, a ``PUT`` JSON body or a ``Forwarded``
        header. Markers are derived from *trusted_base* so the controls speak the
        target's own origin.
        """
        markers = Markers.from_origin(trusted_base)
        inj = injection
        if inj.location == "query" and inj.behavior == "hpp" and inj.hpp_benign is None:
            inj = replace(inj, hpp_benign=markers.hpp_benign)
        found = await self._scan_injection(inj, entry, param, trusted_base, headers, markers)
        if synthetic:
            found = [f.model_copy(update={"synthetic": True}) for f in found]
        return found

    async def _scan_injection(
        self,
        injection: Injection,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        headers: dict[str, str] | None,
        markers: Markers = DEFAULT_MARKERS,
    ) -> list[Finding]:
        """Controls + ranked ladder for one (endpoint, param, injection)."""
        from .controls import BaselineVerdict

        canary_port = urlsplit(self.canary_base).port
        baseline = await baseline_control(
            self.lab_fetcher, entry, param, headers, injection, markers=markers
        )
        # NO_SINK (no benign value accepted) normally suppresses as an
        # optimisation. But an origin-scoped fixture can be strict enough to
        # reject every benign same-origin value yet still accept an
        # authority-confusion attack (a host-only/port-ignoring or network-path
        # guard). There, NO_SINK is not "no sink" -- it is "benign input is
        # refused" -- so proceed to the ladder; the L0 input-dependence gate, the
        # negative control and double-confirm still guard against false
        # positives. A FIXED endpoint (input-independent, e.g. the safe-partner
        # trap) is always suppressed.
        origin_scoped = trusted_base.registrable_domain is None
        if baseline.suppresses and not (
            origin_scoped and baseline.verdict == BaselineVerdict.NO_SINK
        ):
            return []
        if await negative_control(
            self.lab_fetcher, entry, param, self.canary_host, headers, injection,
            markers=markers, canary_port=canary_port,
        ):
            return []  # detector misfires here; everything is suspect
        candidates = _candidates_for(
            injection,
            trusted_base,
            self.canary_host,
            self.canary_ip,
            canary_port,
            self.payload_packs,
            self.max_pack_candidates,
            self.landing_paths,
        )
        results = await asyncio.gather(
            *(self._verify(c, entry, param, headers, injection, markers) for c in candidates),
            return_exceptions=True,
        )
        # A transport drop while verifying one payload shape must not abort the
        # whole candidate: drop that shape and keep the rest. A non-transport
        # error is a real bug, so re-raise it. If no shape survives, no finding.
        pairs: list[tuple[Candidate, Verification]] = []
        for c, r in zip(candidates, results, strict=True):
            if isinstance(r, ProbeError):
                continue
            if isinstance(r, BaseException):
                raise r
            if c.requires_browser and not r.reached[Tier.L3_BROWSER]:
                continue
            pairs.append((c, r))
        if not pairs:
            return []

        # Keep the most impactful: severity first (a client-side XSS outranks a
        # bare off-site redirect even at lower confidence), then tier, then score.
        def strength(pair: tuple[Candidate, Verification]) -> tuple[int, int, int]:
            c, v = pair
            final = v.chain.final_origin
            sev = classify_severity(
                param, dangerous=_is_xss(v), scheme=final.scheme if final else None
            )
            return (int(sev), int(v.tier), c.result.disagreement_score)

        best_c, best_v = max(pairs, key=strength)

        emit = (
            best_v.reached[Tier.L1_HEADER]
            or best_v.tier >= Tier.L2_CHAIN
            or _is_script_sink_candidate(best_v)
        )
        if not emit:
            return []

        reproduced = False
        if best_v.tier >= Tier.L2_CHAIN:
            reproduced = await self._double_confirm(
                best_c, entry, param, trusted_base, headers, injection, markers
            )
            if not reproduced:
                return []  # confirmed hit that would not reproduce: drop

        final = best_v.chain.final_origin
        xss = _is_xss(best_v)
        severity: Severity = classify_severity(
            param, dangerous=xss, scheme=final.scheme if final else None
        )
        request = injection.place(entry, param, best_c.payload)
        raw_headers = {**(headers or {}), **request.headers}
        # Evidence bundles should not persist authentication material.
        sensitive_header_markers = (
            "authorization",
            "cookie",
            "token",
            "secret",
            "session",
            "api-key",
            "apikey",
            "credential",
        )
        request_headers = {
            key: (
                "[REDACTED]"
                if any(marker in key.lower() for marker in sensitive_header_markers)
                else value
            )
            for key, value in raw_headers.items()
        }
        finding = Finding(
            target=entry,
            param=param,
            payload=best_c.payload,
            surface=_surface_of(best_v),
            chain=_chain_hops(best_v.chain),
            browser_final_origin=best_v.browser_final_host,
            browser_divergence=best_v.browser_divergence,
            confidence_tier=best_v.tier,
            fooled_validators=list(best_c.result.fooled_validators),
            disagreement_score=best_c.result.disagreement_score,
            canary_nonce=best_v.canary_nonce,
            canary_seen=best_v.canary_seen,
            canary_hit=best_v.canary_hit,
            final_host=best_v.final_host,
            dangerous=xss,
            script_execution_candidate=_is_script_sink_candidate(best_v),
            script_execution_confirmed=xss,
            severity=severity,
            reproduced=reproduced,
            stop_reason=best_v.notes,
            injection=injection.label,
            request_method=request.method.upper(),
            request_headers=request_headers,
            request_body_b64=(
                base64.b64encode(request.body).decode("ascii")
                if request.body is not None else None
            ),
        )
        return [finding.model_copy(update={"impact": classify_impact(finding)})]

    async def scan(self, targets: list[ScanTarget]) -> list[Finding]:
        """Scan every target concurrently; findings sorted by severity then tier.

        A per-target transport failure (:class:`ProbeError`) is non-fatal: that
        target yields no findings and bumps :attr:`unreachable`, while every
        reachable target still scans. A non-transport exception is a real bug and
        propagates.
        """
        errors = 0

        async def _one(t: ScanTarget) -> list[Finding]:
            nonlocal errors
            try:
                return await self.scan_param(
                    t.entry, t.param, t.trusted_base,
                    headers=t.headers, synthetic=t.synthetic,
                )
            except ProbeError:
                errors += 1  # no await between read and write: safe under asyncio
                return []

        results = await asyncio.gather(*(_one(t) for t in targets))
        # Scanner is frozen; record the count once via the standard escape hatch.
        object.__setattr__(self, "unreachable", errors)
        findings = [f for group in results for f in group]
        findings.sort(key=lambda f: (int(f.severity), int(f.confidence_tier)), reverse=True)
        return findings

    async def _double_confirm(
        self,
        candidate: Candidate,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        headers: dict[str, str] | None,
        injection: Injection,
        markers: Markers = DEFAULT_MARKERS,
    ) -> bool:
        """Re-verify a confirmed hit with a fresh nonce; True if it reproduces."""
        if candidate.script_marker is not None:
            # Re-run script execution with a fresh, unpredictable marker so a
            # stale DOM attribute or coincidental reflection cannot reproduce it.
            marker2 = mint_nonce()
            payload2 = _script_execution_payload(marker2)
            recheck = Candidate(
                payload2,
                evaluate(payload2, trusted_base),
                None,
                None,
                requires_browser=candidate.requires_browser,
                script_marker=marker2,
            )
            verification = await self._verify(
                recheck, entry, param, headers, injection, markers
            )
            return _is_xss(verification)
        if candidate.shape_index is None or trusted_base.host is None:
            # No nonce-bearing shape to re-mint (e.g. dangerous/header payload):
            # re-run as-is.
            v = await self._verify(candidate, entry, param, headers, injection, markers)
            required_tier = Tier.L3_BROWSER if candidate.requires_browser else Tier.L2_CHAIN
            return v.tier >= required_tier
        nonce2 = mint_nonce()
        payload2 = nonce_payloads(
            self.canary_host,
            nonce2,
            trusted_base.host,
            trusted_base.scheme,
            self.canary_ip,
            urlsplit(self.canary_base).port,
            trusted_port=trusted_base.port,
        )[candidate.shape_index]
        recheck = Candidate(
            payload2, evaluate(payload2, trusted_base), nonce2, candidate.shape_index
        )
        v = await self._verify(recheck, entry, param, headers, injection, markers)
        return v.tier >= Tier.L2_CHAIN
