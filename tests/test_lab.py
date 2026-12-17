"""Ground-truth lab self-consistency tests.

The central guarantee: every endpoint the manifest labels ``vuln`` actually
produces an off-site redirect with its listed bypass, every endpoint labelled
``safe`` resists the *entire* Step 2 ranked queue, and the labels therefore
mean what the Step 6 benchmark will assume.

The lab is driven through a minimal raw-ASGI client rather than httpx: the
whole point of these payloads is that they are malformed URLs, and httpx's
strict URL parser refuses to even represent a ``Location`` like
``https:%2f%2f...`` or ``javascript:...`` -- exactly the responses a vulnerable
app emits. Raw ASGI sees the bytes a browser would.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, quote, urlencode

import pytest
from starlette.types import ASGIApp, Message

from redirectible.differential.browser import resolve_origin
from redirectible.differential.origin import Origin
from redirectible.differential.validators import PANEL
from redirectible.engine.rank import generate_ranked
from redirectible.lab.app import PARTNER_REDIRECT, create_app
from redirectible.lab.manifest import (
    CANARY_HOST,
    FUZZ_MANIFEST,
    MANIFEST,
    LabEndpoint,
    fuzz_safe_endpoints,
    fuzz_vuln_endpoints,
    safe_endpoints,
    vuln_endpoints,
)

BASE_URL = "https://trusted.com"
BASE_ORIGIN = Origin("https", "trusted.com", None)
_FORM_CT = "application/x-www-form-urlencoded"

#: Hosts a safe endpoint is allowed to send a browser to: the trusted origin,
#: its sibling, and the fixed partner the baseline control always uses. Never
#: an attacker-injected host.
SAFE_HOSTS = {None, "trusted.com", "app.trusted.com", "partner.example"}


async def asgi_get(
    app: ASGIApp,
    path: str,
    params: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    *,
    method: str = "GET",
    body: bytes = b"",
    raw_query: str | None = None,
) -> tuple[int, dict[str, str], str]:
    """Issue a request against an ASGI app and collect status, headers and body."""
    query = raw_query if raw_query is not None else urlencode(params or {})
    scope: dict[str, object] = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": query.encode(),
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "scheme": "http",
        "server": ("lab", 80),
        "client": ("1.2.3.4", 5555),
        "asgi": {"version": "3.0"},
    }
    status = 0
    out_headers: list[tuple[bytes, bytes]] = []
    response_body = b""
    request_body = body
    sent = False

    async def receive() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": request_body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        nonlocal status, out_headers, response_body
        if message["type"] == "http.response.start":
            status = message["status"]
            out_headers = message["headers"]
        elif message["type"] == "http.response.body":
            response_body += message.get("body", b"")

    await app(scope, receive, send)
    decoded = {k.decode().lower(): v.decode() for k, v in out_headers}
    return status, decoded, response_body.decode("utf-8", "replace")


def _is_internal(location: str) -> bool:
    return (
        location.startswith("/")
        and not location.startswith("//")
        and not location.startswith("/\\")
    )


def _extract_target(status: int, headers: dict[str, str], body: str) -> str | None:
    """Pull the redirect destination from whichever sink the response used."""
    if status in (301, 302, 303, 307, 308):
        return headers.get("location")
    refresh = headers.get("refresh")
    if refresh and "url=" in refresh:
        return refresh.split("url=", 1)[1]
    match = re.search(r'content="0;url=([^"]+)"', body) or re.search(
        r'location\.href = "([^"]+)"', body
    )
    return match.group(1) if match else None


async def follow(
    app: ASGIApp,
    path: str,
    params: dict[str, str],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str, int]:
    """Follow internal (site-relative) hops; return the first external response."""
    status, out_headers, body = await asgi_get(app, path, params, headers)
    hops = 0
    while status in (301, 302, 303, 307, 308) and hops < 6:
        location = out_headers.get("location", "")
        if not _is_internal(location):
            break
        if "?" in location:
            target_path, query = location.split("?", 1)
            status, out_headers, body = await asgi_get(app, target_path, dict(parse_qsl(query)))
        else:
            status, out_headers, body = await asgi_get(app, location)
        hops += 1
    return status, out_headers, body, hops


def _resolved_host(target: str | None) -> str | None:
    if target is None:
        return None
    origin = resolve_origin(target, BASE_URL)
    return origin.host if origin else None


def _is_offsite(target: str | None) -> bool:
    if target is None:
        return False
    origin = resolve_origin(target, BASE_URL)
    if origin is None:
        return False
    if origin.is_dangerous_scheme:
        return True
    return origin.registrable_domain != BASE_ORIGIN.registrable_domain


def _headers_for(endpoint: LabEndpoint) -> dict[str, str]:
    if endpoint.requires_header is not None:
        return {endpoint.requires_header[0]: endpoint.requires_header[1]}
    return {}


def _host_of(value: str) -> str:
    v = value.strip()
    parsed = resolve_origin(v if ("//" in v or ":" in v) else f"//{v}", BASE_URL)
    return parsed.host if parsed and parsed.host else value


async def fire(app: ASGIApp, endpoint: LabEndpoint, value: str) -> str | None:
    """Reach *endpoint* with *value* the way its declared injection reaches it."""
    extra = _headers_for(endpoint)
    param = endpoint.param or "next"
    if endpoint.inject == "path":
        status, headers, body = await asgi_get(
            app, f"{endpoint.path}/{quote(value, safe='')}", {}, extra
        )
        return _extract_target(status, headers, body)
    if endpoint.inject == "body_form":
        status, headers, body = await asgi_get(
            app, endpoint.path, headers={**extra, "content-type": _FORM_CT},
            method="POST", body=urlencode({param: value}).encode(),
        )
        return _extract_target(status, headers, body)
    if endpoint.inject == "body_json":
        status, headers, body = await asgi_get(
            app, endpoint.path, headers={**extra, "content-type": "application/json"},
            method="POST", body=json.dumps({param: value}).encode(),
        )
        return _extract_target(status, headers, body)
    if endpoint.inject == "header":
        status, headers, body = await asgi_get(
            app, endpoint.path, {}, {**extra, "x-forwarded-host": _host_of(value)}
        )
        return _extract_target(status, headers, body)
    if endpoint.inject == "query_hpp":
        raw = f"{urlencode({param: 'https://trusted.com/'})}&{urlencode({param: value})}"
        status, headers, body = await asgi_get(app, endpoint.path, headers=extra, raw_query=raw)
        return _extract_target(status, headers, body)
    if endpoint.inject == "query_array":
        status, headers, body, _ = await follow(app, endpoint.path, {f"{param}[]": value}, extra)
        return _extract_target(status, headers, body)
    status, headers, body, _ = await follow(app, endpoint.path, {param: value}, extra)
    return _extract_target(status, headers, body)


# --- manifest / lab wiring --------------------------------------------------


def test_every_bypassable_validator_has_a_vuln_endpoint() -> None:
    panel_names = {v.name for v in PANEL}
    vuln_validators = {e.validator for e in vuln_endpoints() if e.validator}
    # Exactly netloc_eq is absent from the vuln set -- it is the robust idiom.
    assert panel_names - vuln_validators == {"urlparse_netloc_eq"}
    # ...and it appears instead as a safe endpoint.
    safe_validators = {e.validator for e in safe_endpoints() if e.validator}
    assert "urlparse_netloc_eq" in safe_validators


def test_manifest_paths_are_unique_and_registered() -> None:
    paths = [e.path for e in MANIFEST]
    assert len(paths) == len(set(paths))
    app = create_app()
    registered = {route.path for route in app.routes}  # type: ignore[attr-defined]
    for endpoint in MANIFEST:
        if endpoint.inject == "path":
            # The path-injection route is registered with a {dest:path} suffix.
            assert any(
                r.startswith(f"{endpoint.path}/") for r in registered
            ), f"{endpoint.path} (path injection) not registered"
        else:
            assert endpoint.path in registered


# --- the ground-truth guarantee --------------------------------------------


@pytest.mark.parametrize("endpoint", vuln_endpoints(), ids=lambda e: e.path)
async def test_vuln_endpoint_fires_offsite_with_its_bypass(endpoint: LabEndpoint) -> None:
    app = create_app()
    assert endpoint.bypass is not None
    target = await fire(app, endpoint, endpoint.bypass)
    assert target is not None, f"{endpoint.path} did not redirect for its bypass"
    assert _is_offsite(target), (
        f"{endpoint.path} bypass {endpoint.bypass!r} -> {target!r} not off-site"
    )


@pytest.mark.parametrize("endpoint", vuln_endpoints(), ids=lambda e: e.path)
async def test_vuln_endpoint_does_not_fire_offsite_for_benign(endpoint: LabEndpoint) -> None:
    app = create_app()
    # A benign same-site value on the endpoint's own injection surface.
    benign = "trusted.com" if endpoint.inject == "header" else "https://trusted.com/account"
    target = await fire(app, endpoint, benign)
    assert not _is_offsite(target), f"{endpoint.path} leaked off-site on a benign same-site input"


# --- the checkpoint: safe endpoints resist the whole engine -----------------


async def test_safe_endpoints_resist_the_full_ranked_queue() -> None:
    app = create_app()
    ranked = generate_ranked(BASE_ORIGIN, CANARY_HOST)
    assert ranked, "expected a non-empty ranked queue"
    leaks: list[tuple[str, str, str | None]] = []
    for endpoint in safe_endpoints():
        for item in ranked:
            target = await fire(app, endpoint, item.payload)
            host = _resolved_host(target)
            if host not in SAFE_HOSTS:
                leaks.append((endpoint.path, item.payload, target))
    assert leaks == [], f"safe endpoints leaked to an attacker host: {leaks[:5]}"


# --- sink-mechanism behaviours ----------------------------------------------


async def test_catch_all_control_always_redirects_offsite() -> None:
    app = create_app()
    # Even a benign input goes off-site -- but to a *fixed* partner, not input.
    status, headers, body, _ = await follow(app, "/safe/catch_all_offsite", {"next": "/home"})
    assert _extract_target(status, headers, body) == PARTNER_REDIRECT
    # And an attack payload still only reaches that same fixed partner.
    status, headers, body, _ = await follow(
        app, "/safe/catch_all_offsite", {"next": "https://trusted.com.evil.example"}
    )
    assert _extract_target(status, headers, body) == PARTNER_REDIRECT


async def test_chain_is_three_redirects_with_only_the_last_vulnerable() -> None:
    app = create_app()
    status, headers, body, internal_hops = await follow(
        app, "/vuln/sink_chain_3hop", {"next": "https://trusted.com.evil.example"}
    )
    # Two internal bounces plus the final off-site hop == 3 redirects.
    assert internal_hops == 2
    assert _is_offsite(_extract_target(status, headers, body))


async def test_authed_sink_only_redirects_with_session() -> None:
    app = create_app()
    payload = {"next": "https://trusted.com.evil.example"}
    no_session, _, _, _ = await follow(app, "/vuln/sink_authed", payload)
    assert no_session == 401
    status, headers, body, _ = await follow(
        app, "/vuln/sink_authed", payload, {"x-session": "valid"}
    )
    assert _is_offsite(_extract_target(status, headers, body))


async def test_dangerous_sink_reflects_a_dangerous_scheme() -> None:
    app = create_app()
    status, headers, body, _ = await follow(
        app, "/vuln/sink_dangerous", {"next": "javascript:alert(1)"}
    )
    target = _extract_target(status, headers, body)
    assert target == "javascript:alert(1)"
    origin = resolve_origin(target or "", BASE_URL)
    assert origin is not None and origin.is_dangerous_scheme


# --- Step 9: fuzz-only ground truth -----------------------------------------


def test_fuzz_manifest_is_all_fuzz_only_paramless_and_registered() -> None:
    # Every fuzz-only row must be flagged, kept out of the default manifest, and
    # linked by its *bare* path (no redirect-shaped query param) so the crawler
    # discovers it paramless.
    default_paths = {e.path for e in MANIFEST}
    app = create_app()
    registered = {route.path for route in app.routes}  # type: ignore[attr-defined]
    for e in FUZZ_MANIFEST:
        assert e.fuzz_only, f"{e.path} must be flagged fuzz_only"
        assert e.path not in default_paths, f"{e.path} leaked into the default manifest"
        if e.inject == "path":
            assert any(r.startswith(f"{e.path}/") for r in registered)
        else:
            assert e.path in registered
    # The default manifest carries no fuzz-only row (default math untouched).
    assert all(not e.fuzz_only for e in MANIFEST)


@pytest.mark.parametrize("endpoint", fuzz_vuln_endpoints(), ids=lambda e: e.path)
async def test_fuzz_vuln_endpoint_fires_offsite_with_its_bypass(endpoint: LabEndpoint) -> None:
    app = create_app()
    assert endpoint.bypass is not None
    target = await fire(app, endpoint, endpoint.bypass)
    assert target is not None, f"{endpoint.path} did not redirect for its bypass"
    assert _is_offsite(target), (
        f"{endpoint.path} bypass {endpoint.bypass!r} -> {target!r} not off-site"
    )


@pytest.mark.parametrize("endpoint", fuzz_vuln_endpoints(), ids=lambda e: e.path)
async def test_fuzz_vuln_endpoint_does_not_fire_offsite_for_benign(endpoint: LabEndpoint) -> None:
    app = create_app()
    benign = "trusted.com" if endpoint.inject == "header" else "https://trusted.com/account"
    target = await fire(app, endpoint, benign)
    assert not _is_offsite(target), f"{endpoint.path} leaked off-site on a benign input"


async def test_fuzz_safe_decoys_resist_the_full_ranked_queue() -> None:
    app = create_app()
    ranked = generate_ranked(BASE_ORIGIN, CANARY_HOST)
    assert ranked
    leaks: list[tuple[str, str, str | None]] = []
    for endpoint in fuzz_safe_endpoints():
        for item in ranked:
            target = await fire(app, endpoint, item.payload)
            if _resolved_host(target) not in SAFE_HOSTS:
                leaks.append((endpoint.path, item.payload, target))
    assert leaks == [], f"fuzz-only safe decoys leaked to an attacker host: {leaks[:5]}"
