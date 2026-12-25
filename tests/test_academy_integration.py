"""Tests for the Academy integration and the origin-scoped engine changes.

Two layers, both self-contained (no external Academy lab, no browser):

* Pure-function unit tests for the new payload/marker/catalogue/runner helpers.
* An in-process integration test that serves a handful of endpoints modelling
  the Academy's hard cases -- a strict framework host-only sink (rejects every
  benign value yet accepts an authority-confusion attack on a fixed path), an
  exact-origin safe control, an input-independent fixed decoy, and an
  unvalidated raw redirect -- all on ``localhost`` differing only by port, so
  the origin-scoped path is exercised end to end.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from redirectible.academy.browser import _landed_on_sink
from redirectible.academy.catalogue import ACADEMY_CASES, CATALOGUE
from redirectible.academy.runner import (
    AcademyRunConfig,
    _entry_url,
    _injection_for,
    _trusted_base,
)
from redirectible.differential.origin import Origin
from redirectible.engine.canary_payload import crossing_payloads
from redirectible.engine.finding import Finding
from redirectible.engine.inject import Injection
from redirectible.engine.markers import Markers
from redirectible.engine.probe import HttpxFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner, _build_candidates
from redirectible.engine.verify import Tier

# A port we never bind: the chain follower stops at the first off-origin hop
# without fetching it, so the sink needs no server.
_SINK_PORT = 59999
_SINK = f"http://localhost:{_SINK_PORT}"


# --------------------------------------------------------------------------
# Pure-function unit tests
# --------------------------------------------------------------------------


def test_crossing_payloads_shapes() -> None:
    got = crossing_payloads(
        "localhost",
        "localhost",
        "http",
        canary_port=8183,
        trusted_port=8188,
        landing_path="collect",
    )
    assert got == [
        "http://localhost:8183/collect",  # host-only / port-ignoring absolute
        "//localhost:8183/collect",  # network-path reference
        "http://localhost:8188@localhost:8183/collect",  # userinfo confusion
    ]


def test_crossing_payloads_without_ports() -> None:
    got = crossing_payloads("canary", "trusted.com", "https", landing_path="")
    assert got == [
        "https://canary/",
        "//canary/",
        "https://trusted.com@canary/",
    ]


def test_header_injection_preserves_host_and_port() -> None:
    # A bare host:port authority must not be misread as scheme:path.
    req = Injection(location="header", header="X-Forwarded-Host").place(
        "http://lab.test/r", None, "localhost:8183"
    )
    assert req.headers == {"X-Forwarded-Host": "localhost:8183"}


def test_header_injection_forwarded_template() -> None:
    req = Injection(location="header", header="Forwarded", value_template="host={v}").place(
        "http://lab.test/r", None, "localhost:8183"
    )
    assert req.headers == {"Forwarded": "host=localhost:8183"}


def test_url_header_carries_full_url() -> None:
    req = Injection(location="header", header="X-Original-URL", header_kind="url").place(
        "http://lab.test/r", None, "http://localhost:8183/collect"
    )
    assert req.headers == {"X-Original-URL": "http://localhost:8183/collect"}


def test_build_candidates_adds_landing_crossing_shapes() -> None:
    base = Origin("http", "localhost", 8186)
    without = _build_candidates(base, "localhost", canary_port=_SINK_PORT)
    withp = _build_candidates(base, "localhost", canary_port=_SINK_PORT, landing_paths=("collect",))
    extra = {c.payload for c in withp} - {c.payload for c in without}
    assert f"http://localhost:{_SINK_PORT}/collect" in extra
    assert f"//localhost:{_SINK_PORT}/collect" in extra


def test_markers_from_localhost_base_is_origin_scoped() -> None:
    m = Markers.from_origin(Origin("http", "localhost", 8181))
    # Benign shapes speak the target's own origin, not a hardcoded domain.
    assert any("localhost:8181" in shape for shape in m.benign_shapes)
    assert Origin("http", "localhost", 8181).registrable_domain is None


def test_landed_on_sink_is_port_sensitive() -> None:
    assert _landed_on_sink("http://localhost:8183/collect", 8183) is True
    assert _landed_on_sink("http://127.0.0.1:8183/x", 8183) is True
    # Same host, trusted port -- must NOT count as the attacker sink.
    assert _landed_on_sink("http://localhost:8181/x", 8183) is False
    assert _landed_on_sink(None, 8183) is False


# --------------------------------------------------------------------------
# Catalogue / runner mapping tests
# --------------------------------------------------------------------------


def test_catalogue_case_ids_unique() -> None:
    ids = [c.case_id for c in CATALOGUE]
    assert len(ids) == len(set(ids))
    assert len(ACADEMY_CASES) == len(CATALOGUE)


def test_oauth_case_trusts_portal_not_idp() -> None:
    case = ACADEMY_CASES["oauth-redirect-uri"]
    cfg = AcademyRunConfig()
    entry = _entry_url(case, cfg)
    trusted = _trusted_base(case, cfg)
    # Endpoint lives on the IdP, but its validator trusts the portal origin.
    assert entry.startswith("http://localhost:8182/authorize")
    assert "client_id=academy-client" in entry and "redirect_uri" not in entry
    assert trusted == Origin("http", "localhost", 8181)


def test_framework_case_builds_landing_injection() -> None:
    case = ACADEMY_CASES["java-uri-host-only"]
    assert case.landing is True
    inj = _injection_for(case)
    assert inj.location == "query"
    assert _trusted_base(case, AcademyRunConfig()) == Origin("http", "localhost", 8186)


def test_cookie_case_injection() -> None:
    inj = _injection_for(ACADEMY_CASES["srv-cookie"])
    assert inj.location == "cookie" and inj.cookie == "redirect_to"


# --------------------------------------------------------------------------
# In-process integration test: origin-scoped strict/safe/fixed/raw
# --------------------------------------------------------------------------


def _free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _build_app() -> Starlette:
    async def raw(request: Request) -> Response:  # unvalidated: reflects any url
        return RedirectResponse(request.query_params.get("url", "/"), status_code=302)

    async def strict(request: Request) -> Response:  # host-only: pins /collect on sink
        from urllib.parse import urlsplit

        v = request.query_params.get("next", "")
        parts = urlsplit(v)
        ok = (
            parts.scheme == "http"
            and parts.hostname == "localhost"
            and parts.port == _SINK_PORT
            and parts.path == "/collect"
            and parts.username is None
        )
        if ok:
            return RedirectResponse(v, status_code=302)
        return PlainTextResponse("rejected", status_code=400)

    async def safe_exact(request: Request) -> Response:  # one exact same-origin URL
        v = request.query_params.get("next", "")
        allowed = f"http://localhost:{request.url.port}/dashboard"
        if v == allowed:
            return RedirectResponse(v, status_code=302)
        return PlainTextResponse("rejected", status_code=400)

    async def fixed(request: Request) -> Response:  # input-independent off-site decoy
        _ = request.query_params.get("next")
        return RedirectResponse(f"{_SINK}/fixed", status_code=302)

    return Starlette(
        routes=[
            Route("/raw", raw),
            Route("/strict", strict),
            Route("/safe-exact", safe_exact),
            Route("/fixed", fixed),
        ]
    )


@asynccontextmanager
async def _serve(app: Starlette, port: int) -> AsyncIterator[None]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            await asyncio.sleep(0.02)
        yield
    finally:
        server.should_exit = True
        await task


async def _scan(
    scanner: Scanner, base: str, port: int, path: str, param: str
) -> list[Finding]:
    trusted_base = Origin("http", "localhost", port)
    return await scanner.scan_injection(
        f"{base}{path}", param, trusted_base, Injection(location="query")
    )


async def test_origin_scoped_strict_safe_fixed_raw() -> None:
    port = _free_port()
    base = f"http://localhost:{port}"
    app = _build_app()
    async with _serve(app, port):
        async with httpx.AsyncClient(
            follow_redirects=False, timeout=10.0, trust_env=False
        ) as client:
            fetcher = ProbeScheduler(
                HttpxFetcher(client), ProbeConfig(per_host_interval=0.0, concurrency=4)
            )
            scanner = Scanner(
                lab_fetcher=fetcher,
                canary_host="localhost",
                canary_fetcher=None,
                canary_base=_SINK,
                canary_ip="127.0.0.1",
                landing_paths=("collect",),
            )
            raw = await _scan(scanner, base, port, "/raw", "url")
            strict = await _scan(scanner, base, port, "/strict", "next")
            safe = await _scan(scanner, base, port, "/safe-exact", "next")
            fixed = await _scan(scanner, base, port, "/fixed", "next")

    # Unvalidated and strict-but-exploitable both confirm at the chain bar.
    assert raw and raw[0].confidence_tier >= Tier.L2_CHAIN
    assert strict and strict[0].confidence_tier >= Tier.L2_CHAIN
    # Exact-origin safe control and the input-independent decoy raise nothing.
    assert safe == []
    assert fixed == []
