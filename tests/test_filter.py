"""Candidate filter, auth prioritisation and template dedup."""

from __future__ import annotations

from redirectible.discovery.filter import (
    CandidatePriority,
    qualifying_params,
    select_candidates,
    value_looks_redirecty,
)
from redirectible.discovery.param_wordlist import (
    PARAMETER_GROUPS,
    REDIRECT_PARAMS,
    parameter_family,
)


def test_parameter_catalogue_is_case_insensitive_and_deduplicated() -> None:
    lowered = [name.casefold() for name in REDIRECT_PARAMS]
    assert len(lowered) == len(set(lowered))
    assert {"oauth_oidc", "saml_sso", "logout", "framework_navigation",
            "api_callback", "generic_navigation"} <= set(PARAMETER_GROUPS)


def test_parameter_families_classify_contextual_aliases() -> None:
    from redirectible.discovery.param_wordlist import parameter_families

    assert parameter_family("postLogoutRedirectUri") == "oauth_oidc"
    assert parameter_family("Relay_State") == "saml_sso"
    assert parameter_family("returnTo") == "framework_navigation"
    assert parameter_family("callbackUrl") == "oauth_oidc"
    assert "api_callback" in parameter_families("callbackUrl")
    assert parameter_family("unrelated") == "unknown"


def test_contextual_parameter_aliases_qualify_and_rank() -> None:
    matches = qualifying_params(
        "https://x.test/authorize?post_logout_redirect_uri=/signed-out"
        "&relay_state=/saml&returnTo=/home&targetUrl=https%3A%2F%2Fother.test%2F"
    )
    priorities = {name: priority for name, priority in matches}
    assert priorities["post_logout_redirect_uri"] is CandidatePriority.AUTH
    assert priorities["relay_state"] is CandidatePriority.AUTH
    assert priorities["returnTo"] is CandidatePriority.AUTH  # /authorize context
    assert priorities["targetUrl"] is CandidatePriority.AUTH  # same endpoint context


def test_generic_contextual_alias_is_not_automatically_auth_priority() -> None:
    matches = qualifying_params("https://x.test/go?returnTo=/home&next_url=/account")
    priorities = {name: priority for name, priority in matches}
    assert priorities["returnTo"] is CandidatePriority.URL_SHAPED
    assert priorities["next_url"] is CandidatePriority.URL_SHAPED
    assert all(priority is not CandidatePriority.AUTH for priority in priorities.values())


def test_observed_parameter_catalogue_expansion_does_not_expand_active_synthesis() -> None:
    from redirectible.discovery.param_wordlist import SYNTH_PARAMS

    # High-volume synthesis remains intentionally narrower than the observed
    # name catalogue; new aliases are recognized without being injected.
    assert len(SYNTH_PARAMS) < len(REDIRECT_PARAMS)
    assert "post_logout_redirect_uri" in REDIRECT_PARAMS
    assert "post_logout_redirect_uri" not in SYNTH_PARAMS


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
