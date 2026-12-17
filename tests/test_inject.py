"""Part 2: injection methods & locations.

Three layers of coverage:

1. Unit tests of :class:`Injection.place` -- each location/behaviour produces
   the right :class:`ProbeRequest` (URL, method, headers, body), and the
   default ``QUERY`` placement is byte-identical to the original builder.
2. Transport support: :class:`AsgiFetcher` round-trips a non-GET method and a
   request body, so a POST-body injection actually reaches the app.
3. Engine level: every new Part 2 vulnerable lab endpoint confirms at L2+ with
   the expected injection label, and every new safe endpoint stays silent.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import pytest

from redirectible.canary.sink import create_sink_app
from redirectible.differential.origin import Origin
from redirectible.engine.finding import Finding
from redirectible.engine.inject import (
    QUERY,
    Injection,
    ProbeRequest,
    extra_injections,
)
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner, ScanTarget
from redirectible.engine.verify import Tier
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST, MANIFEST, by_path

TRUSTED_BASE = Origin("https", "trusted.com", None)
_LAB_AUTHORITY = "lab.test"
_ENTRY = "http://lab.test/go"
_VALUE = "https://trusted.com.evil.example"


# --- 1. Injection.place unit tests ------------------------------------------


def test_query_default_is_byte_identical_to_original_builder() -> None:
    # The original engine appended exactly ?param=urlencode({param: value}).
    req = QUERY.place(_ENTRY, "next", _VALUE)
    assert req == ProbeRequest(url=f"{_ENTRY}?{urlencode({'next': _VALUE})}", method="GET")
    assert req.headers == {}
    assert req.body is None


def test_query_appends_with_ampersand_when_query_already_present() -> None:
    req = QUERY.place(f"{_ENTRY}?a=1", "next", _VALUE)
    assert req.url == f"{_ENTRY}?a=1&{urlencode({'next': _VALUE})}"


def test_query_without_param_returns_entry_untouched() -> None:
    assert QUERY.place(_ENTRY, None, _VALUE).url == _ENTRY


def test_query_hpp_sends_benign_first_payload_last() -> None:
    inj = Injection(location="query", behavior="hpp")
    req = inj.place(_ENTRY, "next", _VALUE)
    pairs = parse_qs(urlsplit(req.url).query, keep_blank_values=True)["next"]
    assert len(pairs) == 2
    assert pairs[0] == "https://trusted.com/"  # benign guard-passer first
    assert pairs[-1] == _VALUE  # payload last
    assert inj.label == "query:hpp"


def test_query_array_uses_bracketed_key() -> None:
    inj = Injection(location="query", behavior="array")
    req = inj.place(_ENTRY, "next", _VALUE)
    assert parse_qs(urlsplit(req.url).query)["next[]"] == [_VALUE]
    assert inj.label == "query:array"


def test_path_appends_fully_encoded_trailing_segment() -> None:
    req = Injection(location="path").place("http://lab.test/r/", None, _VALUE)
    parts = urlsplit(req.url)
    # One trailing segment, fully percent-encoded (no stray slashes decoded).
    assert parts.path == "/r/" + quote(_VALUE, safe="")
    assert "/" not in parts.path.rsplit("/", 1)[-1]
    assert req.method == "GET"


def test_body_form_builds_urlencoded_body_and_header() -> None:
    inj = Injection(location="body_form", method="POST")
    req = inj.place(_ENTRY, "next", _VALUE)
    assert req.method == "POST"
    assert req.headers["content-type"] == "application/x-www-form-urlencoded"
    assert req.body is not None
    assert parse_qs(req.body.decode())["next"] == [_VALUE]
    assert req.url == _ENTRY  # body injection never mutates the URL
    assert inj.label == "body_form:post"


def test_body_json_builds_json_body_and_header() -> None:
    req = Injection(location="body_json", method="POST").place(_ENTRY, "next", _VALUE)
    assert req.headers["content-type"] == "application/json"
    assert req.body is not None
    assert json.loads(req.body.decode()) == {"next": _VALUE}


def test_header_injection_reduces_url_payload_to_bare_host() -> None:
    inj = Injection(location="header", header="X-Forwarded-Host")
    req = inj.place(_ENTRY, None, "https://evil.example/path")
    assert req.headers == {"X-Forwarded-Host": "evil.example"}
    assert req.url == _ENTRY  # header injection never mutates the URL
    assert req.body is None
    assert inj.label == "header:x-forwarded-host"


def test_header_injection_takes_bare_host_as_is() -> None:
    req = Injection(location="header", header="X-Forwarded-Host").place(
        _ENTRY, None, "evil.example"
    )
    assert req.headers == {"X-Forwarded-Host": "evil.example"}


def test_header_injection_with_no_resolvable_host_places_no_header() -> None:
    # A relative path has no host; the probe must stay inert, not send a header.
    req = Injection(location="header", header="X-Forwarded-Host").place(
        _ENTRY, None, "/just/a/path"
    )
    assert req.headers == {}


def test_needs_param_is_true_only_for_param_bearing_locations() -> None:
    assert Injection(location="query").needs_param is True
    assert Injection(location="body_form").needs_param is True
    assert Injection(location="body_json").needs_param is True
    assert Injection(location="path").needs_param is False
    assert Injection(location="header", header="X-Forwarded-Host").needs_param is False


def test_extra_injections_excludes_host_header_by_design() -> None:
    headers = {i.header for i in extra_injections() if i.location == "header"}
    assert "Host" not in headers
    # X-Forwarded-Host is the canonical reflected-host surface and present.
    assert "X-Forwarded-Host" in headers


# --- 2. Fetcher transport: method + body round-trip -------------------------


async def test_asgi_fetcher_round_trips_post_body() -> None:
    """A POST with a urlencoded body must reach the app and drive its logic."""
    fetcher = AsgiFetcher(create_app(), _LAB_AUTHORITY)
    body = urlencode({"next": _VALUE}).encode()
    resp = await fetcher.fetch(
        "http://lab.test/vuln/post_redirect",
        {"content-type": "application/x-www-form-urlencoded"},
        method="POST",
        body=body,
    )
    # The app read the body, validated the first-occurrence guard, and bounced
    # off-site to the authority-affix host.
    assert resp.status_code in (301, 302, 303, 307, 308)
    assert "evil.example" in (resp.headers.get("location") or "")


async def test_asgi_fetcher_defaults_stay_get_with_no_body() -> None:
    fetcher = AsgiFetcher(create_app(), _LAB_AUTHORITY)
    resp = await fetcher.fetch("http://lab.test/")
    assert resp.status_code == 200


# --- 3. Engine level: new endpoints via their own injection surface ---------


async def _scan_one(entry_path: str, param: str | None) -> list[Finding]:
    no_delay = ProbeConfig(per_host_interval=0.0)
    lab = ProbeScheduler(AsgiFetcher(create_app(), _LAB_AUTHORITY), no_delay)
    canary = ProbeScheduler(AsgiFetcher(create_sink_app(), "canary"), no_delay)
    scanner = Scanner(lab_fetcher=lab, canary_host=CANARY_HOST, canary_fetcher=canary)
    target = ScanTarget(f"http://{_LAB_AUTHORITY}{entry_path}", param, TRUSTED_BASE)
    return await scanner.scan([target])


#: Each new Part 2 vulnerable endpoint and the injection label it should surface.
_PART2_VULN: tuple[tuple[str, str], ...] = (
    ("/vuln/path_redirect", "path"),
    ("/vuln/post_redirect", "body_form:post"),
    ("/vuln/header_xfh", "header:x-forwarded-host"),
    ("/vuln/hpp_last", "query:hpp"),
    ("/vuln/array_param", "query:array"),
)


@pytest.mark.parametrize(("path", "expected_label"), _PART2_VULN)
async def test_new_vuln_endpoint_confirmed_with_expected_label(
    path: str, expected_label: str
) -> None:
    endpoint = by_path(path)
    findings = await _scan_one(path, endpoint.param)
    assert findings, f"{path} produced no finding"
    f = findings[0]
    assert f.confidence_tier >= Tier.L2_CHAIN, (
        f"{path} not confirmed (tier={f.confidence_tier.name})"
    )
    assert f.injection == expected_label, (
        f"{path} surfaced injection={f.injection!r}, expected {expected_label!r}"
    )


@pytest.mark.parametrize(
    "path", ["/safe/path_fixed", "/safe/post_allowlist", "/safe/header_fixed"]
)
async def test_new_safe_endpoint_stays_silent(path: str) -> None:
    endpoint = by_path(path)
    findings = await _scan_one(path, endpoint.param)
    assert findings == [], f"{path} must stay silent, got {[f.injection for f in findings]}"


def test_part2_manifest_rows_present() -> None:
    # Guard against a manifest edit silently dropping a Part 2 endpoint.
    paths = {e.path for e in MANIFEST}
    for path, _ in _PART2_VULN:
        assert path in paths
    for path in ("/safe/path_fixed", "/safe/post_allowlist", "/safe/header_fixed"):
        assert path in paths
