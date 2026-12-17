"""Unit tests for the browser-truth resolver transforms, in isolation."""

from __future__ import annotations

import pytest

from redirectible.differential.browser import resolve_origin

BASE = "https://trusted.com"


def test_removes_interior_tab() -> None:
    o = resolve_origin("https://ev\til.com", BASE)
    assert o is not None and o.host == "evil.com"


def test_strips_leading_control_and_space() -> None:
    o = resolve_origin("  \x01\x00https://evil.com  ", BASE)
    assert o is not None and o.host == "evil.com"


def test_removes_newline_and_cr() -> None:
    o = resolve_origin("https://evil\r\n.com", BASE)
    assert o is not None and o.host == "evil.com"


@pytest.mark.parametrize(
    "raw",
    ["https:evil.com", "https:/evil.com", "https://evil.com", "https:///evil.com"],
)
def test_leading_slashes_collapse(raw: str) -> None:
    o = resolve_origin(raw, BASE)
    assert o is not None and o.host == "evil.com"


def test_backslash_folds_to_slash() -> None:
    o = resolve_origin("https:\\\\evil.com", BASE)
    assert o is not None and o.host == "evil.com"


def test_userinfo_split_on_last_at() -> None:
    o = resolve_origin("https://a@trusted.com@evil.com", BASE)
    assert o is not None and o.host == "evil.com"


def test_authority_ends_at_first_slash() -> None:
    o = resolve_origin("https://evil.com/trusted.com", BASE)
    assert o is not None and o.host == "evil.com"


def test_port_is_parsed_and_stripped_from_host() -> None:
    o = resolve_origin("https://evil.com:8443/x", BASE)
    assert o is not None and o.host == "evil.com" and o.port == 8443


def test_non_special_scheme_is_hostless() -> None:
    o = resolve_origin("data:text/html,x", BASE)
    assert o is not None and o.host is None and o.scheme == "data"


def test_scheme_relative_inherits_base_scheme() -> None:
    o = resolve_origin("//evil.com", "http://trusted.com")
    assert o is not None and o.scheme == "http" and o.host == "evil.com"


def test_backslash_scheme_relative_when_base_special() -> None:
    o = resolve_origin("/\\evil.com", BASE)
    assert o is not None and o.host == "evil.com"


def test_relative_path_stays_on_base() -> None:
    o = resolve_origin("/account/settings", BASE)
    assert o is not None and o.host == "trusted.com"


def test_empty_returns_none() -> None:
    assert resolve_origin("   \t\n", BASE) is None


def test_percent_encoded_unicode_dot_host_normalizes_to_canary() -> None:
    # A percent-encoded ideographic full stop in the host (how a server carries
    # it in a latin-1 Location header) is decoded, then IDNA-normalised to ".".
    o = resolve_origin("https://trusted.com@evil%E3%80%82example/x", BASE)
    assert o is not None and o.host == "evil.example"


def test_ipv4_literal_forms_resolve_to_dotted_ip() -> None:
    assert resolve_origin("https://3221225985/x", BASE).host == "192.0.2.1"  # type: ignore[union-attr]
    assert resolve_origin("https://0xC0000201/x", BASE).host == "192.0.2.1"  # type: ignore[union-attr]


def test_percent_encoded_delimiter_in_host_is_rejected() -> None:
    # %40 (-> "@") and %2f (-> "/") decode to forbidden host chars: not a real
    # navigation, so no crossing. This guards the decode from opening a bypass.
    assert resolve_origin("https://trusted.com%40evil.example/x", BASE) is None
    assert resolve_origin("https://evil.example%2f.trusted.com/x", BASE) is None
