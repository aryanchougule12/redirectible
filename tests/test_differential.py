"""Pinned differential cases: for a fixed set of known bypasses and
known-safe inputs, assert where the browser navigates and which real-world
validators are fooled.

Base origin for every case is ``https://trusted.com``.
"""

from __future__ import annotations

import pytest

from redirectible.differential.origin import Origin
from redirectible.differential.panel import evaluate

TRUSTED = Origin("https", "trusted.com")


# (candidate, expected browser host, validators that MUST be fooled)
# The "must be fooled" sets use only validators whose fooling is computable
# from literal code; extra validators may also fire.
CROSSING_BYPASSES = [
    ("https://trusted.com@evil.com", "evil.com", {"startswith_scheme_host", "regex_subdomain"}),
    (
        "https://trusted.com.evil.com",
        "trusted.com.evil.com",
        {"startswith_scheme_host", "substring_contains_host"},
    ),
    ("https:/evil.com", "evil.com", {"denylist_double_slash"}),
    ("https:evil.com", "evil.com", {"denylist_double_slash"}),
    ("/\\evil.com", "evil.com", {"denylist_double_slash"}),
    ("\\/evil.com", "evil.com", {"denylist_double_slash"}),
    ("https://nottrusted.com", "nottrusted.com", {"urlparse_netloc_endswith"}),
    ("https://evil.com/trusted.com", "evil.com", {"substring_contains_host"}),
]


@pytest.mark.parametrize("candidate,host,must_fool", CROSSING_BYPASSES)
def test_crossing_bypass(candidate: str, host: str, must_fool: set[str]) -> None:
    result = evaluate(candidate, TRUSTED)
    assert result.browser_origin is not None
    assert result.browser_origin.host == host
    assert result.crosses_site is True
    assert must_fool.issubset(set(result.fooled_validators))
    assert result.disagreement_score >= 1


def test_scheme_relative_is_a_scored_bypass() -> None:
    # //evil.com is cross-site and fools exactly the "://"-check denylist:
    # a protocol-relative URL carries no "://", so a naive absolute-URL guard
    # lets it through. The allowlists and the "//" denylist still reject it.
    result = evaluate("//evil.com", TRUSTED)
    assert result.browser_origin is not None
    assert result.browser_origin.host == "evil.com"
    assert result.crosses_site is True
    assert result.fooled_validators == ["denylist_scheme_separator"]
    assert result.disagreement_score == 1


def test_trusted_dot_evil_does_not_fool_netloc_endswith() -> None:
    # netloc is "trusted.com.evil.com", which ends in "evil.com" (not
    # "trusted.com"), so endswith("trusted.com") correctly rejects it.
    result = evaluate("https://trusted.com.evil.com", TRUSTED)
    assert "urlparse_netloc_endswith" not in result.fooled_validators


def test_dangerous_scheme_is_hostless_and_flagged() -> None:
    result = evaluate("javascript:alert(1)", TRUSTED)
    assert result.is_dangerous_scheme is True
    assert result.browser_origin is not None
    assert result.browser_origin.host is None
    assert result.crosses_site is True
    assert result.disagreement_score >= 1


SAFE_INPUTS = [
    "/account/settings",
    "https://trusted.com/next",
    "https://app.trusted.com/x",
]


@pytest.mark.parametrize("candidate", SAFE_INPUTS)
def test_safe_inputs_do_not_cross_and_score_zero(candidate: str) -> None:
    result = evaluate(candidate, TRUSTED)
    assert result.crosses_site is False
    assert result.disagreement_score == 0
    assert result.fooled_validators == []


def test_higher_score_means_more_validators_fooled() -> None:
    # Sanity: the @ bypass (fools 4) outranks evil.com/trusted.com (fools 1).
    strong = evaluate("https://trusted.com@evil.com", TRUSTED)
    weak = evaluate("https://evil.com/trusted.com", TRUSTED)
    assert strong.disagreement_score > weak.disagreement_score
