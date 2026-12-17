"""Candidate filter, auth prioritisation and template dedup."""

from __future__ import annotations

from redirectible.discovery.filter import (
    CandidatePriority,
    select_candidates,
    value_looks_redirecty,
)


def test_redirect_params_kept_junk_dropped() -> None:
    urls = [
        "https://x.test/go?next=/home",  # wordlist param
        "https://x.test/p?foo=https://elsewhere.test/x",  # url-shaped value, non-wordlist
        "https://x.test/search?q=shoes",  # neither -> dropped
        "https://x.test/article?id=42",  # neither -> dropped
    ]
    got = select_candidates(urls)
    kept = {(c.url, c.param) for c in got}
    assert ("https://x.test/go?next=/home", "next") in kept
    assert ("https://x.test/p?foo=https://elsewhere.test/x", "foo") in kept
    assert not any("/search" in c.url for c in got)
    assert not any("/article" in c.url for c in got)


def test_value_variants_collapse_to_one() -> None:
    urls = [f"https://x.test/go?next=/page/{i}" for i in range(100)]
    got = select_candidates(urls)
    assert len(got) == 1
    assert got[0].param == "next"


def test_numeric_path_ids_collapse() -> None:
    urls = [
        "https://x.test/u/1/redir?next=/a",
        "https://x.test/u/2/redir?next=/b",
        "https://x.test/u/3/redir?next=/c",
    ]
    got = select_candidates(urls)
    assert len(got) == 1


def test_uuid_path_ids_collapse() -> None:
    urls = [
        "https://x.test/o/550e8400-e29b-41d4-a716-446655440000/go?url=/a",
        "https://x.test/o/550e8400-e29b-41d4-a716-446655440999/go?url=/b",
    ]
    got = select_candidates(urls)
    assert len(got) == 1


def test_auth_params_float_to_top() -> None:
    urls = [
        "https://x.test/a?next=/home",
        "https://x.test/b?url=/dash",
        "https://x.test/c?redirect_uri=/callback",
        "https://x.test/d?RelayState=/saml",
    ]
    got = select_candidates(urls)
    assert got[0].priority is CandidatePriority.AUTH
    assert got[1].priority is CandidatePriority.AUTH
    top_params = {(got[0].param or "").lower(), (got[1].param or "").lower()}
    assert top_params == {"redirect_uri", "relaystate"}


def test_auth_endpoint_path_boosts_priority() -> None:
    urls = ["https://x.test/login?next=/account"]
    got = select_candidates(urls)
    assert got[0].priority is CandidatePriority.AUTH


def test_url_shaped_outranks_plain_wordlist() -> None:
    urls = [
        "https://x.test/a?next=sometoken",  # wordlist, not url-shaped
        "https://x.test/b?next=https://elsewhere.test/x",  # url-shaped
    ]
    got = select_candidates(urls)
    assert got[0].url == "https://x.test/b?next=https://elsewhere.test/x"
    assert got[0].priority is CandidatePriority.URL_SHAPED
    assert got[1].priority is CandidatePriority.WORDLIST


def test_encoded_values_detected() -> None:
    assert value_looks_redirecty("%2f%2fevil.test")
    assert value_looks_redirecty("https%3a%2f%2fevil.test")
    assert value_looks_redirecty("/relative/path")
    assert not value_looks_redirecty("plainword")
    assert not value_looks_redirecty("")


def test_two_params_on_one_url_yield_two_candidates() -> None:
    got = select_candidates(["https://x.test/go?next=/a&redirect_uri=/cb"])
    params = sorted((c.param or "") for c in got)
    assert params == ["next", "redirect_uri"]
