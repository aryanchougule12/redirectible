"""Impact-classification unit tests (Part 4).

These pin the honest line the impact layer draws: a credential the canary
actually logged is ``proven``; an auth-return parameter with no observed
credential is reported but ``proven=False`` ("manual verification required").
"""

from __future__ import annotations

from redirectible.engine.finding import Finding, Severity
from redirectible.engine.impact import (
    ImpactClass,
    classify_impact,
    credentials_in_query,
    detect_oauth_flow,
)
from redirectible.engine.verify import Tier


def _finding(**over: object) -> Finding:
    base: dict[str, object] = {
        "target": "https://app.example/go",
        "param": "next",
        "payload": "https://trusted.com@evil.example/",
        "confidence_tier": Tier.L2_CHAIN,
        "severity": Severity.MEDIUM,
        "final_host": "evil.example",
    }
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def test_detect_oauth_flow_needs_redirect_param_and_marker() -> None:
    assert detect_oauth_flow(
        "https://idp.example/authorize?response_type=code"
        "&client_id=abc&redirect_uri=https://app.example/cb"
    )
    # redirect param alone is not an authorize endpoint
    assert not detect_oauth_flow("https://app.example/go?redirect_uri=https://x")
    # marker alone is not either
    assert not detect_oauth_flow("https://app.example/go?scope=openid")
    assert not detect_oauth_flow("https://app.example/go?next=https://x")


def test_credentials_in_query_finds_bearer_keys_only() -> None:
    assert credentials_in_query("code=abc&state=xyz") == ["code"]
    assert credentials_in_query("access_token=a&id_token=b") == ["access_token", "id_token"]
    assert credentials_in_query("foo=1&bar=2") == []
    # case-insensitive key match
    assert credentials_in_query("CODE=abc") == ["code"]
    assert credentials_in_query("code=") == []
    assert credentials_in_query("code=%20") == []
    assert credentials_in_query("code=&access_token=real") == ["access_token"]


def test_proven_oauth_code_theft_from_canary_log() -> None:
    f = _finding(
        param="redirect_uri",
        confidence_tier=Tier.L4_OOB_PROVEN,
        canary_nonce="deadbeef",
        canary_seen=True,
        canary_hit={
            "nonce": "deadbeef",
            "path": "/deadbeef",
            "query": "code=SECRET&state=s",
            "referer": None,
        },
    )
    impact = classify_impact(f)
    assert impact.category is ImpactClass.OAUTH_CODE_THEFT
    assert impact.proven is True
    assert impact.leaked_params == ["code"]


def test_proven_token_exfiltration_for_non_oauth_credential() -> None:
    f = _finding(
        param="return",
        confidence_tier=Tier.L4_OOB_PROVEN,
        canary_nonce="deadbeef",
        canary_seen=True,
        canary_hit={
            "nonce": "deadbeef",
            "path": "/deadbeef",
            "query": "SAMLResponse=PHNhbWw%2B",
            "referer": None,
        },
    )
    impact = classify_impact(f)
    assert impact.category is ImpactClass.TOKEN_EXFILTRATION
    assert impact.proven is True
    assert impact.leaked_params == ["samlresponse"]


def test_credentials_are_not_proven_without_matching_l4_evidence() -> None:
    f = _finding(
        param="redirect_uri",
        confidence_tier=Tier.L2_CHAIN,
        canary_nonce="deadbeef",
        canary_seen=True,
        canary_hit={
            "nonce": "deadbeef",
            "path": "/deadbeef",
            "query": "code=SECRET",
        },
    )
    impact = classify_impact(f)
    assert impact.proven is False
    assert impact.leaked_params == []


def test_credentials_are_not_proven_when_canary_nonce_does_not_match() -> None:
    f = _finding(
        param="redirect_uri",
        confidence_tier=Tier.L4_OOB_PROVEN,
        canary_nonce="deadbeef",
        canary_seen=True,
        canary_hit={
            "nonce": "othernonce",
            "path": "/othernonce",
            "query": "code=SECRET",
        },
    )
    impact = classify_impact(f)
    assert impact.proven is False
    assert impact.leaked_params == []


def test_oauth_param_without_canary_is_unproven() -> None:
    f = _finding(param="redirect_uri", confidence_tier=Tier.L2_CHAIN)
    impact = classify_impact(f)
    assert impact.category is ImpactClass.OAUTH_CODE_THEFT
    assert impact.proven is False  # flow shape warrants it; not observed


def test_auth_param_without_canary_is_unproven_token_leak() -> None:
    f = _finding(param="state", confidence_tier=Tier.L2_CHAIN)
    impact = classify_impact(f)
    assert impact.category is ImpactClass.TOKEN_EXFILTRATION
    assert impact.proven is False


def test_plain_confirmed_redirect_is_proven_phishing() -> None:
    f = _finding(param="next", confidence_tier=Tier.L2_CHAIN)
    impact = classify_impact(f)
    assert impact.category is ImpactClass.OFFSITE_PHISHING
    assert impact.proven is True


def test_unconfirmed_script_execution_candidate_is_not_proven() -> None:
    f = _finding(
        payload="javascript:void(document.documentElement.setAttribute('marker','value'))",
        surface="js_sink",
        script_execution_candidate=True,
        script_execution_confirmed=False,
        dangerous=False,
        severity=Severity.MEDIUM,
        confidence_tier=Tier.L0_CANDIDATE,
    )
    impact = classify_impact(f)
    assert impact.category is ImpactClass.CLIENT_SIDE_EXEC
    assert impact.cwe == "CWE-79"
    assert impact.proven is False
    assert "Potential" in impact.headline


def test_dangerous_scheme_is_client_side_exec() -> None:
    f = _finding(
        param="next",
        dangerous=True,
        script_execution_confirmed=True,
        severity=Severity.CRITICAL,
        confidence_tier=Tier.L3_BROWSER,
    )
    impact = classify_impact(f)
    assert impact.category is ImpactClass.CLIENT_SIDE_EXEC
    assert impact.cwe == "CWE-79"
    assert impact.proven is True
