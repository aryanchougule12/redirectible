"""Render a human-submittable proof-of-concept from a Finding.

The output is written to read like the body of a HackerOne/Bugcrowd report:
what the bug is, the exact request, what the server did, why our validator-panel
says it is a real bypass (which CWE idioms it beat), how to reproduce it, and a
concrete fix. Everything comes from the recorded Finding -- no claim the scan
did not establish.
"""

from __future__ import annotations

from ..engine.finding import AUTH_PARAMS, Finding, Severity
from ..engine.impact import Impact, classify_impact
from ..engine.verify import Tier

#: Open redirect is CWE-601; a dangerous-scheme reflection that executes is XSS.
CWE_OPEN_REDIRECT = "CWE-601"
CWE_XSS = "CWE-79"


def cwe_for(finding: Finding) -> str:
    return CWE_XSS if finding.dangerous else CWE_OPEN_REDIRECT


def impact_of(finding: Finding) -> Impact:
    """The finding's stored impact, recomputed if absent (older findings.json)."""
    return finding.impact or classify_impact(finding)


def _impact_block(finding: Finding) -> str:
    impact = impact_of(finding)
    status = "**Proven by this scan.**" if impact.proven else "**Manual verification required.**"
    return f"**Impact:** {impact.headline}\n\n{impact.detail}\n\n{status}"


def severity_rationale(finding: Finding) -> str:
    if finding.dangerous:
        return (
            "Dangerous-scheme payload reflected into a client-side sink: the "
            "browser executes attacker JavaScript (client-side code execution)."
        )
    if finding.param is not None and finding.param.strip().lower() in AUTH_PARAMS:
        return (
            f"The `{finding.param}` parameter is commonly used in an SSO/return flow. "
            "An attacker-controlled destination may expose authorization response "
            "data, but actual credential delivery must be established separately."
        )
    return (
        "User input controls the redirect destination, sending victims to an "
        "attacker-chosen origin."
    )


def _proof_line(finding: Finding) -> str:
    if finding.confidence_tier >= Tier.L4_OOB_PROVEN:
        return (
            f"Proven out-of-band (L4): the canary sink independently logged this "
            f"probe's one-time nonce `{finding.canary_nonce}` (see `canary_hit.json`)."
        )
    if finding.confidence_tier == Tier.L2_CHAIN:
        return (
            "Confirmed by chain resolution (L2): following every redirect hop, the "
            f"final origin resolves to the attacker host `{finding.final_host}`."
        )
    if finding.confidence_tier == Tier.L1_HEADER:
        return (
            "Candidate (L1): the parameter reaches a client-side redirect sink that "
            f"resolves to `{finding.final_host}`; a browser is required to follow it."
        )
    return "Candidate (L0): the parameter demonstrably feeds the redirect sink."


def _probe_url(finding: Finding) -> str:
    return finding.chain[0].url if finding.chain else finding.target


def _repro_steps(finding: Finding) -> str:
    url = _probe_url(finding)
    lines = [
        f"1. Send the request in `request.http` "
        f"(`{finding.request_method.upper()} {url}`)."
    ]
    surface = finding.surface or "redirect"
    if surface in {"js_sink", "meta_refresh"}:
        lines.append(
            f"2. Open the URL in a browser: the {surface} executes and navigates to "
            f"`{finding.final_host}` (a raw `curl` will not follow it)."
        )
    else:
        lines.append(
            f"2. Observe the `{surface}` pointing off-site; following it lands on "
            f"`{finding.final_host}`."
        )
    if finding.confidence_tier >= Tier.L4_OOB_PROVEN:
        lines.append(
            f"3. The canary at the redirect target logs nonce `{finding.canary_nonce}` "
            "with your request's Referer (`canary_hit.json`)."
        )
    return "\n".join(lines)


_FIX = (
    "Do not derive the redirect destination from unvalidated user input. If a "
    "dynamic redirect is unavoidable, validate the target against an allowlist of "
    "exact, fully-qualified origins (scheme + host + port) after parsing it with a "
    "WHATWG-compliant URL parser, and reject backslashes, embedded userinfo (`@`), "
    "scheme-relative (`//`) and malformed-scheme (`https:/`, `https:\\`) forms. "
    "Prefer mapping an opaque key to a server-side URL table over reflecting the "
    "destination at all."
)


def _provenance_block(finding: Finding) -> str:
    """A visible honesty callout when the parameter was injected, not observed.

    The finding is still real -- it cleared the same canary-verified ladder and
    negative controls -- but the parameter was introduced by active-fuzz, so the
    report says so plainly rather than implying the target already used it.
    """
    if not finding.synthetic:
        return ""
    return (
        "\n> **Provenance:** this parameter was *injected by the scanner's "
        "active-fuzz mode* and was **not observed in the target's own URLs**. "
        "The redirect it enables is confirmed by the same canary-verified "
        "ladder as any other finding; only the parameter's origin differs. "
        "Confirm the endpoint accepts this parameter in the target's real "
        "flows before reporting.\n"
    )


def render_poc(finding: Finding) -> str:
    """Return the full Markdown PoC for one finding."""
    validators = (
        ", ".join(f"`{v}`" for v in finding.fooled_validators)
        if finding.fooled_validators
        else "(none recorded)"
    )
    sev: Severity = finding.severity
    danger_note = " (dangerous scheme)" if finding.dangerous else ""
    param_note = (
        " (INJECTED by scanner — not observed in the target's own URLs)"
        if finding.synthetic
        else ""
    )
    provenance = _provenance_block(finding)
    return f"""# Open Redirect in `{finding.param}` — {sev.label} ({cwe_for(finding)})

**Target:** `{finding.target}`
**Parameter:** `{finding.param}`{param_note}
**Surface:** {finding.surface or "redirect"}
**Confidence:** {finding.confidence_tier.name}
**Severity:** {sev.label}
**Reproduced:** {"yes (second independent nonce)" if finding.reproduced else "n/a"}
{provenance}
## Summary

{severity_rationale(finding)}

{_proof_line(finding)}

## Impact

{_impact_block(finding)}

## Payload

```
{finding.payload}
```

Browser-resolved final host: `{finding.final_host}`{danger_note}

## Why validators miss it

This value is permitted by, i.e. defeats, the following validator idioms
(each a real-world redirect check): {validators}.

A validator and the browser disagree on where this URL points — the defining
property of a parser-differential open redirect.

## Reproduction

{_repro_steps(finding)}

See `request.http`, `response.http`, `chain.json`, and `repro.sh` in this bundle.

## Suggested fix

{_FIX}
"""
