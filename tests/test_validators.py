"""Unit tests for each validator model.

Every validator is exercised with an input it should allow (a bypass, for the
weak idioms; a legitimate same-site URL, for the robust ones) and an input it
should reject. This proves each idiom is modelled correctly and that none is
dead code, independent of the differential pins.
"""

from __future__ import annotations

from redirectible.differential.validators import PANEL, Validator

V: dict[str, Validator] = {v.name: v for v in PANEL}
HOST = "trusted.com"
SCHEME = "https"


def test_panel_is_eleven_unique_named_validators() -> None:
    names = [v.name for v in PANEL]
    assert len(names) == len(set(names))
    assert len(PANEL) == 11


def test_every_validator_has_emulated_code() -> None:
    assert all(v.emulates for v in PANEL)
    assert all(v.kind in {"allowlist", "denylist"} for v in PANEL)


def test_startswith_bypassed_by_userinfo() -> None:
    assert V["startswith_scheme_host"].allows("https://trusted.com@evil.com", HOST, SCHEME) is True
    assert V["startswith_scheme_host"].allows("https://evil.com", HOST, SCHEME) is False


def test_substring_bypassed_by_host_in_path() -> None:
    assert V["substring_contains_host"].allows("https://evil.com/trusted.com", HOST, SCHEME) is True
    assert V["substring_contains_host"].allows("https://evil.com", HOST, SCHEME) is False


def test_regex_unanchored_bypass() -> None:
    assert V["regex_subdomain"].allows("https://trusted.com.evil.com", HOST, SCHEME) is True
    assert V["regex_subdomain"].allows("https://evil.com", HOST, SCHEME) is False


def test_netloc_eq_is_robust() -> None:
    # Exact equality keeps userinfo in netloc, so the @ bypass is rejected.
    assert V["urlparse_netloc_eq"].allows("https://trusted.com@evil.com", HOST, SCHEME) is False
    assert V["urlparse_netloc_eq"].allows("https://trusted.com/next", HOST, SCHEME) is True


def test_netloc_endswith_bypassed_by_lookalike() -> None:
    assert V["urlparse_netloc_endswith"].allows("https://nottrusted.com", HOST, SCHEME) is True
    assert V["urlparse_netloc_endswith"].allows("https://evil.com", HOST, SCHEME) is False


def test_hostname_endswith_is_robust_and_null_safe() -> None:
    v = V["urlparse_hostname_endswith"]
    assert v.allows("https://app.trusted.com/x", HOST, SCHEME) is True
    assert v.allows("https://trusted.com@evil.com", HOST, SCHEME) is False
    # hostname is None for a scheme-only URL; must not raise.
    assert v.allows("javascript:alert(1)", HOST, SCHEME) is False


def test_decode_once_bypassed_by_encoded_scheme() -> None:
    v = V["decode_once_startswith"]
    assert v.allows("https%3A%2F%2Ftrusted.com@evil.com", HOST, SCHEME) is True
    assert v.allows("https://evil.com", HOST, SCHEME) is False


def test_denylist_double_slash() -> None:
    # Single slash slips past the "//" denylist.
    assert V["denylist_double_slash"].allows("https:/evil.com", HOST, SCHEME) is True
    assert V["denylist_double_slash"].allows("https://evil.com", HOST, SCHEME) is False


def test_denylist_scheme_and_slashes() -> None:
    assert V["denylist_scheme_and_slashes"].allows("https:/evil.com", HOST, SCHEME) is True
    assert V["denylist_scheme_and_slashes"].allows("https://evil.com", HOST, SCHEME) is False
    # No leading "//" and hostless: not blocked, and no crash on None hostname.
    assert V["denylist_scheme_and_slashes"].allows("javascript:alert(1)", HOST, SCHEME) is True


def test_denylist_scheme_separator() -> None:
    v = V["denylist_scheme_separator"]
    # Protocol-relative and single-slash carry no "://" and slip past.
    assert v.allows("//evil.com", HOST, SCHEME) is True
    assert v.allows("https:/evil.com", HOST, SCHEME) is True
    # A fully-absolute off-site URL contains "://" and is blocked.
    assert v.allows("https://evil.com", HOST, SCHEME) is False


def test_numeric_host_bypassed_by_decimal_dword() -> None:
    v = V["numeric_or_trusted_host"]
    # A decimal-dword IPv4 is an all-digit hostname, allowed as an "internal id".
    assert v.allows("https://3221225985/", HOST, SCHEME) is True
    # The trusted host is allowed; a normal off-site host and the dotted/hex
    # IPv4 forms (not all-digit) are rejected.
    assert v.allows("https://trusted.com/next", HOST, SCHEME) is True
    assert v.allows("https://evil.com", HOST, SCHEME) is False
    assert v.allows("https://192.0.2.1/", HOST, SCHEME) is False
    assert v.allows("https://0xC0000201/", HOST, SCHEME) is False
