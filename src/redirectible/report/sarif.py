"""Emit SARIF 2.1.0 so findings drop straight into GitHub code scanning.

Kept deliberately minimal but valid: a single run, one rule per CWE actually
seen, and one result per finding with a severity level, a message, and a
location (the vulnerable URL). ``tests/test_report.py`` asserts the structure
GitHub requires.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from typing import Any

from ..engine.finding import Finding, Severity
from .poc import cwe_for, impact_of

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"

#: SARIF severity levels GitHub understands.
_LEVEL = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

_RULES: dict[str, dict[str, Any]] = {
    "CWE-601": {
        "id": "CWE-601",
        "name": "OpenRedirect",
        "shortDescription": {"text": "URL redirection to untrusted site (open redirect)"},
        "helpUri": "https://cwe.mitre.org/data/definitions/601.html",
    },
    "CWE-79": {
        "id": "CWE-79",
        "name": "CrossSiteScripting",
        "shortDescription": {
            "text": "Dangerous-scheme redirect enabling client-side code execution"
        },
        "helpUri": "https://cwe.mitre.org/data/definitions/79.html",
    },
}


def _tool_version() -> str:
    try:
        return version("redirectible")
    except PackageNotFoundError:  # pragma: no cover - installed in all envs here
        return "0.0.0"


def _result(finding: Finding) -> dict[str, Any]:
    rule_id = cwe_for(finding)
    impact = impact_of(finding)
    provenance = (
        " Parameter INJECTED by scanner (active-fuzz) — not observed in the "
        "target's own URLs."
        if finding.synthetic
        else ""
    )
    return {
        "ruleId": rule_id,
        "level": _LEVEL[finding.severity],
        "message": {
            "text": (
                f"Open redirect via '{finding.param}' on {finding.target}: payload "
                f"{finding.payload} resolves to {finding.final_host} "
                f"({finding.confidence_tier.name}, {finding.severity.label}).{provenance}"
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.target},
                }
            }
        ],
        "properties": {
            "param": finding.param,
            "payload": finding.payload,
            "surface": finding.surface,
            "synthetic": finding.synthetic,
            "confidenceTier": finding.confidence_tier.name,
            "severity": finding.severity.label,
            "canarySeen": finding.canary_seen,
            "canaryNonce": finding.canary_nonce,
            "fooledValidators": list(finding.fooled_validators),
            "reproduced": finding.reproduced,
            "impact": impact.category.value,
            "impactProven": impact.proven,
            "oauthFlow": impact.oauth_flow,
            "leakedParams": list(impact.leaked_params),
        },
    }


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log for *findings*."""
    seen_rules = {cwe_for(f) for f in findings}
    rules = [_RULES[r] for r in ("CWE-601", "CWE-79") if r in seen_rules]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redirectible",
                        "informationUri": "https://github.com/aryan12/redirectible",
                        "version": _tool_version(),
                        "rules": rules,
                    }
                },
                "results": [_result(f) for f in findings],
            }
        ],
    }
