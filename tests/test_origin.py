"""Unit tests for the Origin model and host normalisation."""

from __future__ import annotations

from redirectible.differential.origin import Origin, normalize_host

TRUSTED = Origin("https", "trusted.com")


def test_same_site_subdomain() -> None:
    assert Origin("https", "a.trusted.com").same_site(TRUSTED) is True


def test_same_site_deep_subdomain() -> None:
    assert Origin("https", "a.b.c.trusted.com").same_site(TRUSTED) is True


def test_not_same_site_suffix_trick() -> None:
    # Registrable domain is evil.com, not trusted.com.
    assert Origin("https", "trusted.com.evil.com").same_site(TRUSTED) is False


def test_not_same_site_lookalike() -> None:
    assert Origin("https", "nottrusted.com").same_site(TRUSTED) is False


def test_same_origin_default_port() -> None:
    assert Origin("https", "trusted.com", 443).same_origin(Origin("https", "trusted.com")) is True


def test_different_scheme_not_same_origin() -> None:
    assert Origin("http", "trusted.com").same_origin(Origin("https", "trusted.com")) is False


def test_registrable_domain() -> None:
    assert Origin("https", "a.b.trusted.com").registrable_domain == "trusted.com"


def test_registrable_domain_none_for_scheme_only() -> None:
    assert Origin("javascript", None).registrable_domain is None


def test_normalize_host_lowercases_and_strips_dot() -> None:
    assert normalize_host("EVIL.COM.") == "evil.com"


def test_normalize_host_maps_unicode_full_stop() -> None:
    # U+3002 IDEOGRAPHIC FULL STOP behaves as a label separator in browsers.
    assert normalize_host("evil\u3002com") == "evil.com"


def test_normalize_host_canonicalizes_ipv4_literals() -> None:
    # Decimal-dword, hex-dword, octal and mixed/short forms all canonicalise to
    # dotted-decimal, exactly as a browser parses them.
    assert normalize_host("3221225985") == "192.0.2.1"
    assert normalize_host("0xC0000201") == "192.0.2.1"
    assert normalize_host("0xc0.0x00.0x02.0x01") == "192.0.2.1"
    assert normalize_host("0300.0.0.1") == "192.0.0.1"
    assert normalize_host("192.0.2.1") == "192.0.2.1"


def test_normalize_host_leaves_domains_and_out_of_range_untouched() -> None:
    # A real domain (non-numeric label) and an out-of-range number are never
    # treated as IPv4 literals -- no false canonicalisation.
    assert normalize_host("trusted.com") == "trusted.com"
    assert normalize_host("123.trusted.com") == "123.trusted.com"
    assert normalize_host("999.999.999.999") == "999.999.999.999"
    assert normalize_host("256.0.0.1") == "256.0.0.1"


def test_normalize_host_never_raises_on_bad_label() -> None:
    # Over-long label would make the IDNA codec raise; we must fall back.
    result = normalize_host("x" * 300 + ".com")
    assert result.endswith(".com")


def test_dangerous_scheme_flag() -> None:
    assert Origin("javascript", None).is_dangerous_scheme is True
    assert Origin("data", None).is_dangerous_scheme is True
    assert Origin("https", "trusted.com").is_dangerous_scheme is False


def test_str_and_url() -> None:
    assert str(Origin("https", "trusted.com")) == "https://trusted.com"
    assert Origin("https", "trusted.com", 8443).url == "https://trusted.com:8443"
    assert str(Origin("javascript", None)) == "javascript:"
