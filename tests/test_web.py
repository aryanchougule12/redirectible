"""Tests for the local web dashboard, driven entirely offline.

CI cannot open a browser, so these prove the live behaviour headlessly by
driving the dashboard's real ASGI app in-process:

* a WebSocket run against the in-process lab streams confirmed findings
  (including ``/vuln/startswith``) over the socket *during* the run -- the same
  "prove live without a screen" approach as the TUI Pilot test;
* POSTing the form maps the checkboxes onto the right source set and feeds the
  Max-URLs / rate fields through;
* a run cannot start without the authorized acknowledgement;
* Stop drains the pipeline to a complete result;
* the server binds to loopback only.

HTTP routes are driven with ``httpx.ASGITransport`` and the WebSocket with a
minimal ASGI client harness (below) -- the same in-process ASGI the rest of the
suite already uses -- so no network is touched and Starlette's ``TestClient``
(which pulls an extra HTTP dependency) is not needed. Every run goes through
:func:`assemble_sources` and ``run_hunt_stream``, the same pipeline the CLI
drives, so no scan logic is duplicated.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Mapping
from typing import Any, cast

import httpx

from redirectible.canary.sink import create_sink_app
from redirectible.detect import ProbeResponse
from redirectible.differential.origin import Origin
from redirectible.discovery.active import CrawlSource
from redirectible.engine.finding import Finding
from redirectible.engine.hunt import HuntResult
from redirectible.engine.pipeline import Stat, run_hunt_stream
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner
from redirectible.engine.scope import LiveScope, Scope, ScopedFetcher, ScopeView
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST
from redirectible.tui import FindingFn, ProgressFn, RunConfig, StatFn, assemble_sources
from redirectible.web import (
    _BIND_HOST,
    config_from_form,
    create_web_app,
    run_web,
    stat_frame,
)

_HOST = "trusted.com"
_START = f"https://{_HOST}/"


def _lab_scoped(scope: ScopeView | None = None) -> ScopedFetcher:
    sched = ProbeScheduler(
        AsgiFetcher(create_app()), ProbeConfig(concurrency=8, per_host_interval=0.0)
    )
    return ScopedFetcher(sched, scope if scope is not None else Scope.resolve(_HOST))


def _lab_scanner(scoped: ScopedFetcher) -> Scanner:
    return Scanner(
        lab_fetcher=scoped,
        canary_host=CANARY_HOST,
        canary_fetcher=AsgiFetcher(create_sink_app(), "canary"),
        canary_base="http://canary",
    )


async def _lab_runner(
    config: RunConfig,
    *,
    on_finding: object,
    on_stat: object,
    progress: object,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    """Drive the real streaming pipeline against the ASGI lab."""
    resolved = Scope.resolve(_HOST)
    scope: ScopeView = LiveScope(resolved) if promotions is not None else resolved
    scoped = _lab_scoped(scope)
    scanner = _lab_scanner(scoped)
    sources = assemble_sources(config.sources, scoped=scoped, start=_START, config=config)
    return await run_hunt_stream(
        scope=scope,
        sources=sources,
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=config.workers,
        queue_size=config.queue_size,
        max_candidates=config.max_candidates,
        fuzz=config.fuzz,
        progress=cast(ProgressFn, progress),
        on_finding=cast(FindingFn, on_finding),
        on_stat=cast(StatFn, on_stat),
        shutdown=shutdown,
        promotions=promotions,
    )


class _SlowSource:
    """Yields in-scope candidate URLs slowly, so Stop lands mid-run."""

    key = "slow"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        for i in range(50):
            yield f"https://{_HOST}/vuln/startswith?next=/x{i}"
            await asyncio.sleep(0.02)


async def _slow_lab_runner(
    config: RunConfig,
    *,
    on_finding: object,
    on_stat: object,
    progress: object,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    resolved = Scope.resolve(_HOST)
    scope: ScopeView = LiveScope(resolved) if promotions is not None else resolved
    scoped = _lab_scoped()
    scanner = _lab_scanner(scoped)
    return await run_hunt_stream(
        scope=scope,
        sources=[_SlowSource()],
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=config.workers,
        queue_size=config.queue_size,
        max_candidates=config.max_candidates,
        progress=cast(ProgressFn, progress),
        on_finding=cast(FindingFn, on_finding),
        on_stat=cast(StatFn, on_stat),
        shutdown=shutdown,
        promotions=promotions,
    )


class _HostGraph:
    """Offline host-aware fetcher (``"host/path" -> HTML``) for promotion tests."""

    def __init__(self, pages: Mapping[str, str]) -> None:
        self.pages = dict(pages)
        self.seen: list[str] = []

    async def fetch(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "GET",
        body: bytes | None = None,
    ) -> ProbeResponse:
        from urllib.parse import urlsplit

        self.seen.append(url)
        parts = urlsplit(url)
        key = f"{parts.hostname}{parts.path or '/'}"
        return ProbeResponse(status_code=200, headers={}, text=self.pages.get(key, ""))


class _NullScanner:
    """A scanner that reaches every candidate but confirms nothing."""

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]:
        return []


async def _promote_runner(
    config: RunConfig,
    *,
    on_finding: object,
    on_stat: object,
    progress: object,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    """Drive the real pipeline over a controlled two-host graph.

    trusted.com references an off-scope host (partner.io); the socket test
    promotes it and checks the scope frame comes back.
    """
    pages = {
        f"{_HOST}/": '<a href="/go?next=/a">in</a><a href="https://partner.io/open?next=/p">out</a>',
        "partner.io/": '<a href="/open?next=/p">self</a>',
        "partner.io/open": "",
    }
    fetcher = _HostGraph(pages)
    sched = ProbeScheduler(fetcher, ProbeConfig(concurrency=8, per_host_interval=0.0))
    resolved = Scope.resolve(_HOST)
    scope: ScopeView = LiveScope(resolved) if promotions is not None else resolved
    scoped = ScopedFetcher(sched, scope)
    return await run_hunt_stream(
        scope=scope,
        sources=[CrawlSource(scoped, max_depth=3, start_url=f"https://{_HOST}/")],
        scanner=_NullScanner(),
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=4,
        progress=cast(ProgressFn, progress),
        on_finding=cast(FindingFn, on_finding),
        on_stat=cast(StatFn, on_stat),
        shutdown=shutdown,
        promotions=promotions,
    )


# --- a minimal in-process ASGI WebSocket client -----------------------------


class _WSClosed(Exception):
    """Raised by the harness when the server closed the socket."""


class _ASGIWebSocket:
    """Drive an ASGI app's WebSocket endpoint in-process, no real socket.

    The app runs as a task; client->server and server->client ASGI events pass
    through two queues. This exercises the *real* ``/ws`` route -- accept, the
    config gate, the live stream and the graceful close -- entirely offline.
    """

    def __init__(self, app: Any, path: str = "/ws") -> None:
        self._app = app
        self._path = path
        self._to_server: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._from_server: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._task: asyncio.Task[None] | None = None

    async def __aenter__(self) -> _ASGIWebSocket:
        scope = {
            "type": "websocket",
            "path": self._path,
            "raw_path": self._path.encode(),
            "headers": [],
            "query_string": b"",
            "subprotocols": [],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8090),
        }

        async def receive() -> dict[str, Any]:
            return await self._to_server.get()

        async def send(event: dict[str, Any]) -> None:
            await self._from_server.put(event)

        self._to_server.put_nowait({"type": "websocket.connect"})
        self._task = asyncio.create_task(self._app(scope, receive, send))
        first = await self._from_server.get()
        assert first["type"] == "websocket.accept", first
        return self

    async def __aexit__(self, *exc: object) -> None:
        self._to_server.put_nowait({"type": "websocket.disconnect", "code": 1000})
        if self._task is not None:
            await asyncio.wait_for(self._task, timeout=10)

    async def send_json(self, data: dict[str, Any]) -> None:
        await self._to_server.put({"type": "websocket.receive", "text": json.dumps(data)})

    async def receive_json(self) -> dict[str, Any]:
        event = await self._from_server.get()
        if event["type"] == "websocket.close":
            raise _WSClosed(event.get("code", 1000))
        assert event["type"] == "websocket.send", event
        return cast("dict[str, Any]", json.loads(event["text"]))

    async def drain(self) -> list[dict[str, Any]]:
        """Read frames until the run ends; return them in arrival order."""
        frames: list[dict[str, Any]] = []
        while True:
            frame = await self.receive_json()
            frames.append(frame)
            if frame["type"] in {"finished", "error"}:
                return frames

    async def drain_with_stop(self, expected_sources: set[str]) -> list[dict[str, Any]]:
        """Drain, sending ``stop`` once every requested source has drained.

        The dashboard run stays open past the initial crawl so the operator can
        promote off-scope hosts, so a one-shot test ends it explicitly. Each
        source emits its ``source`` frame only after it has produced every URL,
        so by the time all of them have arrived the whole corpus is discovered
        and queued; the graceful ``stop`` then scans every in-flight candidate
        before the ``finished`` frame, exactly as a real operator's Stop does.
        """
        frames: list[dict[str, Any]] = []
        seen: set[str] = set()
        stopped = False
        while True:
            frame = await self.receive_json()
            frames.append(frame)
            if frame["type"] == "source":
                seen.add(frame["source"])
                if not stopped and expected_sources <= seen:
                    await self.send_json({"action": "stop"})
                    stopped = True
            if frame["type"] in {"finished", "error"}:
                return frames

    async def read_until(
        self, pred: Any, collected: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Read frames (appending to ``collected``) until one matches ``pred``."""
        while True:
            frame = await self.receive_json()
            collected.append(frame)
            if frame["type"] == "error":
                raise AssertionError(f"run errored before match: {frame}")
            if pred(frame):
                return frame


# --- HTTP routes ------------------------------------------------------------


async def _get(app: Any, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


async def _post(app: Any, path: str, body: dict[str, Any]) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.post(path, json=body)


async def test_index_is_served() -> None:
    resp = await _get(create_web_app(runner=_lab_runner), "/")
    assert resp.status_code == 200
    assert "redirectible" in resp.text
    assert '<script src="/dashboard.js" defer></script>' in resp.text
    assert "<script>" not in resp.text
    assert 'data-view="candidates">Candidate inventory' in resp.text
    assert 'id="candidate-rows"' in resp.text


async def test_dashboard_javascript_is_served_as_same_origin_asset() -> None:
    app = create_web_app(runner=_lab_runner)
    resp = await _get(app, "/dashboard.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]
    assert "function startHunt()" in resp.text
    assert '$("start").addEventListener("click", startHunt)' in resp.text
    assert 'lines.join("\\n")' in resp.text
    assert r'class=\"status-pill\"' in resp.text
    assert r'colspan=\"8\" class=\"muted\"' in resp.text
    assert "\x00" not in resp.text
    assert '"\\u0000"' in resp.text
    assert '"\\u0001"' in resp.text
    assert "__SOURCE_KEYS__" not in resp.text


async def test_index_renders_all_source_controls_without_javascript() -> None:
    resp = await _get(create_web_app(runner=_lab_runner), "/")
    assert resp.status_code == 200
    for key in ("w", "cc", "urlscan", "otx", "crawl", "sitemap", "js"):
        assert f'id="src_{key}" name="sources" value="{key}"' in resp.text
    assert "Passive archives" in resp.text
    assert "Active discovery" in resp.text
    assert "Enable JavaScript" in resp.text


async def test_websocket_streams_confirmed_findings_live() -> None:
    app = create_web_app(runner=_lab_runner)
    async with _ASGIWebSocket(app) as ws:
        # Active sources drive the in-process lab offline (passive archive
        # sources would need a live HTTP client); the all/passive-only mapping
        # is covered separately by the /api/config tests.
        await ws.send_json(
            {
                "target": _HOST,
                "authorized": True,
                "src_crawl": True,
                "src_sitemap": True,
                "src_js": True,
            }
        )
        frames = await ws.drain_with_stop({"crawl", "sitemap", "js"})

    kinds = [f["type"] for f in frames]
    assert kinds[0] == "started"
    assert "finished" in kinds
    assert "error" not in kinds

    findings = [f for f in frames if f["type"] == "finding"]
    assert findings, "expected finding frames to arrive over the socket"
    confirmed = [f for f in findings if f["confirmed"]]
    assert confirmed, "expected at least one confirmed finding from the lab"
    assert any("/vuln/startswith" in f["target"] for f in confirmed)
    # A finding frame arrived before the terminal frame -- it streamed live, it
    # was not batched at the end.
    assert kinds.index("finding") < kinds.index("finished")

    # Funnel + per-source telemetry streamed too.
    assert any(f["type"] == "funnel" for f in frames)
    assert any(f["type"] == "source" for f in frames)

    # Discovered-URL events streamed live, each carrying the URL and the source
    # that found it, and arriving before the terminal frame (not batched).
    urls = [f for f in frames if f["type"] == "url"]
    assert urls, "expected per-URL discovery frames to arrive over the socket"
    assert all(f["url"] and f["source"] for f in urls)
    assert all(_HOST in f["url"] for f in urls)
    assert kinds.index("url") < kinds.index("finished")

    # Candidate inventory receives only candidates admitted to the bounded
    # scan queue, plus explicit candidate-limit outcomes.
    queued_candidates = [
        f for f in frames
        if f["type"] == "candidate" and f["candidate_status"] == "queued"
    ]
    assert queued_candidates
    assert all(f["url"] and f["param"] and f["source"] for f in queued_candidates)
    assert all(f["priority"] for f in queued_candidates)
    assert all(f["family"] for f in queued_candidates)
    scanned_pairs = {
        (f["url"], f["param"])
        for f in frames
        if f["type"] == "scan" and f["scan_status"] == "scanning"
    }
    assert all((f["url"], f["param"]) in scanned_pairs for f in queued_candidates)
    # The started frame carried the effective scope for the dashboard header.
    started = frames[0]
    assert started["config"]["scope"]
    assert _HOST in started["config"]["scope"]

    # Safety: no finding lands on a hardened /safe/ endpoint.
    assert not any("/safe/" in f["target"] for f in findings)

    # The detail evidence rides along with each confirmed finding.
    sample = confirmed[0]
    assert sample["detail"]["payload"]
    assert sample["detail"]["poc"], "confirmed findings carry their poc.md content"
    assert sample["detail"]["chain"]


def test_stat_frame_preserves_candidate_metadata() -> None:
    stat = Stat(
        kind="candidate",
        source="crawl",
        url="https://trusted.com/go?next=/account",
        candidate_status="queued",
        reason="observed_parameter",
        param="next",
        priority="auth",
        family="oauth_oidc",
        synthetic=False,
    )
    frame = stat_frame(stat)
    assert frame["type"] == "candidate"
    assert frame["source"] == "crawl"
    assert frame["candidate_status"] == "queued"
    assert frame["param"] == "next"
    assert frame["priority"] == "auth"
    assert frame["family"] == "oauth_oidc"
    assert frame["synthetic"] is False


async def test_finished_frame_reports_recon_totals() -> None:
    app = create_web_app(runner=_lab_runner)
    async with _ASGIWebSocket(app) as ws:
        await ws.send_json(
            {"target": _HOST, "authorized": True, "src_crawl": True, "src_sitemap": True}
        )
        frames = await ws.drain_with_stop({"crawl", "sitemap"})
    finished = next(f for f in frames if f["type"] == "finished")
    assert finished["discovered"] >= finished["candidates"] >= 0
    finding_count = len([f for f in frames if f["type"] == "finding"])
    assert finished["findings"] >= finding_count


def test_stat_frame_maps_offscope_and_scope() -> None:
    # Spec E2: off-scope telemetry carries the referenced URL, its source and its
    # host; the scope-widen signal carries the new scope description.
    off = stat_frame(Stat(kind="offscope", url="https://evil.co.uk/x", source="crawl"))
    assert off == {
        "type": "offscope",
        "url": "https://evil.co.uk/x",
        "source": "crawl",
        "host": "evil.co.uk",
    }
    widened = stat_frame(Stat(kind="scope", scope="*.partner.io, trusted.com"))
    assert widened == {"type": "scope", "scope": "*.partner.io, trusted.com"}


async def test_promote_over_socket_widens_scope() -> None:
    app = create_web_app(runner=_promote_runner)
    async with _ASGIWebSocket(app) as ws:
        await ws.send_json({"target": _HOST, "authorized": True, "src_crawl": True})
        frames: list[dict[str, Any]] = []
        # An off-scope reference to partner.io is surfaced, carrying its host.
        off = await ws.read_until(
            lambda f: f["type"] == "offscope" and f.get("host") == "partner.io",
            frames,
        )
        assert "partner.io" in off["url"]

        # Promote it over the socket; the server routes it into the run.
        await ws.send_json({"action": "promote", "url": off["url"]})
        scope_frame = await ws.read_until(lambda f: f["type"] == "scope", frames)
        assert "partner.io" in scope_frame["scope"]

        # The now-in-scope host is crawled (url frames for it arrive).
        await ws.read_until(
            lambda f: f["type"] == "url" and "partner.io" in f.get("url", ""),
            frames,
        )

        await ws.send_json({"action": "stop"})
        tail = await ws.drain()
    assert tail[-1]["type"] == "finished"


async def test_post_config_maps_checkboxes_to_sources() -> None:
    app = create_web_app(runner=_lab_runner)
    # Individual ticks -> canonical CLI order, not tick order.
    resp = await _post(
        app,
        "/api/config",
        {
            "target": _HOST,
            "authorized": True,
            "src_js": True,
            "src_crawl": True,
            "max_urls": "7",
            "rate": "2.5",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["sources"] == ["crawl", "js"]
    assert body["max_urls"] == 7
    assert body["rate"] == 2.5


async def test_post_config_accepts_explicit_source_array() -> None:
    app = create_web_app(runner=_lab_runner)
    resp = await _post(
        app,
        "/api/config",
        {
            "target": _HOST,
            "authorized": True,
            "sources": ["js", "cc", "crawl"],
            "max_urls": "12",
            "max_depth": "4",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["sources"] == ["cc", "crawl", "js"]
    assert body["max_urls"] == 12
    assert body["max_depth"] == 4


async def test_post_config_all_and_passive_only() -> None:
    app = create_web_app(runner=_lab_runner)
    all_resp = await _post(app, "/api/config", {"target": _HOST, "authorized": True, "all": True})
    assert all_resp.json()["sources"] == [
        "w",
        "cc",
        "urlscan",
        "otx",
        "crawl",
        "sitemap",
        "js",
    ]
    passive = await _post(
        app,
        "/api/config",
        {"target": _HOST, "authorized": True, "all": True, "passive_only": True},
    )
    assert passive.json()["sources"] == ["w", "cc", "urlscan", "otx"]


async def test_post_config_reports_fuzz_flag() -> None:
    app = create_web_app(runner=_lab_runner)
    off = await _post(app, "/api/config", {"target": _HOST, "authorized": True, "all": True})
    assert off.json()["fuzz"] is False
    on = await _post(
        app,
        "/api/config",
        {"target": _HOST, "authorized": True, "all": True, "fuzz": True},
    )
    assert on.json()["fuzz"] is True


def test_config_from_form_sets_fuzz_config() -> None:
    off = config_from_form({"target": _HOST, "authorized": True, "all": True})
    assert off.fuzz is None
    on = config_from_form({"target": _HOST, "authorized": True, "all": True, "fuzz": True})
    assert on.fuzz is not None and on.fuzz.enabled is True


def test_funnel_frame_carries_synth_count() -> None:
    from redirectible.web import stat_frame

    frame = stat_frame(Stat(kind="funnel", discovered=10, candidates=0, scanning=3, synth=3))
    assert frame == {
        "type": "funnel",
        "discovered": 10,
        "candidates": 0,
        "scanning": 3,
        "synth": 3,
        "unreachable": 0,
    }


def test_url_frame_carries_url_and_source() -> None:
    from redirectible.web import stat_frame

    frame = stat_frame(Stat(kind="url", url="https://trusted.com/a?next=/x", source="crawl"))
    assert frame == {
        "type": "url",
        "url": "https://trusted.com/a?next=/x",
        "source": "crawl",
    }


async def test_config_payload_reports_effective_scope() -> None:
    app = create_web_app(runner=_lab_runner)
    # Default is exact-host scope.
    exact = await _post(app, "/api/config", {"target": _HOST, "authorized": True, "all": True})
    exact_body = exact.json()
    assert exact_body["exact_host"] is True
    assert exact_body["include_subdomains"] is False
    assert f"*.{_HOST}" not in exact_body["scope"]
    assert _HOST in exact_body["scope"]

    # Subdomains are included only after explicit opt-in.
    subtree = await _post(
        app,
        "/api/config",
        {
            "target": _HOST,
            "authorized": True,
            "all": True,
            "include_subdomains": True,
        },
    )
    body = subtree.json()
    assert body["exact_host"] is False
    assert body["include_subdomains"] is True
    assert f"*.{_HOST}" in body["scope"]


async def test_run_requires_authorization() -> None:
    app = create_web_app(runner=_lab_runner)
    # The POST gate rejects an unticked box.
    resp = await _post(app, "/api/config", {"target": _HOST, "authorized": False, "all": True})
    assert resp.status_code == 400
    assert "authorized" in resp.json()["error"].lower()

    # And the socket refuses to start a run without it.
    async with _ASGIWebSocket(app) as ws:
        await ws.send_json({"target": _HOST, "authorized": False, "all": True})
        frame = await ws.receive_json()
    assert frame["type"] == "error"
    assert "authorized" in frame["error"].lower()


async def test_config_from_form_requires_a_target() -> None:
    app = create_web_app(runner=_lab_runner)
    resp = await _post(app, "/api/config", {"authorized": True, "all": True})
    assert resp.status_code == 400
    assert "target" in resp.json()["error"].lower()


async def test_max_urls_field_feeds_the_crawler() -> None:
    config = config_from_form(
        {"target": _HOST, "authorized": True, "src_crawl": True, "max_urls": "7"}
    )
    assert config.max_urls == 7
    from redirectible.discovery.active import CrawlSource

    sources = assemble_sources(("crawl",), scoped=_lab_scoped(), start=_START, config=config)
    crawl = next(s for s in sources if isinstance(s, CrawlSource))
    assert crawl.max_urls == 7


def test_max_depth_field_defaults_to_ten_and_zero_means_unbounded() -> None:
    from redirectible.discovery.active import CrawlSource

    explicit = config_from_form(
        {"target": _HOST, "authorized": True, "src_crawl": True, "max_depth": "3"}
    )
    assert explicit.max_depth == 3

    missing = config_from_form({"target": _HOST, "authorized": True, "src_crawl": True})
    assert missing.max_depth == 10

    unbounded = config_from_form(
        {"target": _HOST, "authorized": True, "src_crawl": True, "max_depth": "0"}
    )
    assert unbounded.max_depth is None

    # The depth and the concurrency both reach the crawler the dashboard builds.
    sources = assemble_sources(("crawl",), scoped=_lab_scoped(), start=_START, config=explicit)
    crawl = next(s for s in sources if isinstance(s, CrawlSource))
    assert crawl.max_depth == 3
    assert crawl.concurrency == explicit.concurrency


async def test_stop_drains_the_pipeline_to_a_complete_result() -> None:
    app = create_web_app(runner=_slow_lab_runner)
    async with _ASGIWebSocket(app) as ws:
        await ws.send_json({"target": _HOST, "authorized": True, "src_crawl": True})
        started = await ws.receive_json()
        assert started["type"] == "started"
        # Let the slow source begin producing, then stop mid-flight.
        await asyncio.sleep(0.05)
        await ws.send_json({"action": "stop"})
        frames = await ws.drain()

    # A stopped run still ends in a clean finished frame, never an error.
    assert frames[-1]["type"] == "finished"
    assert not any(f["type"] == "error" for f in frames)
    assert frames[-1]["discovered"] >= 0


def test_server_binds_to_loopback_only(monkeypatch: Any) -> None:
    assert _BIND_HOST == "127.0.0.1"
    captured: dict[str, Any] = {}

    def fake_run(app: object, **kwargs: Any) -> None:
        captured.update(kwargs)

    import uvicorn

    monkeypatch.setattr(uvicorn, "run", fake_run)
    run_web(port=8091, open_browser=False)
    assert captured["host"] == "127.0.0.1"
    assert captured["host"] != "0.0.0.0"
    assert captured["port"] == 8091


class _FakeTimer:
    """Records the scheduled browser-open and runs it at once on start()."""

    calls: list[tuple[float, Any]] = []

    def __init__(self, interval: float, func: Any) -> None:
        self.interval = interval
        self.func = func

    def start(self) -> None:
        type(self).calls.append((self.interval, self.func))
        self.func()


def _capture_run(monkeypatch: Any) -> dict[str, Any]:
    """Stub ``uvicorn.run`` so run_web never blocks; capture its kwargs."""
    import uvicorn

    captured: dict[str, Any] = {}

    def fake_run(app: object, **kwargs: Any) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    return captured


def test_run_web_opens_browser_when_requested(monkeypatch: Any) -> None:
    import threading
    import webbrowser

    captured = _capture_run(monkeypatch)
    opened: list[str] = []
    _FakeTimer.calls = []

    def fake_open(url: str, *args: Any, **kwargs: Any) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(webbrowser, "open", fake_open)
    monkeypatch.setattr(threading, "Timer", _FakeTimer)

    run_web(port=8099, open_browser=True)

    assert captured["host"] == "127.0.0.1"  # loopback bind unchanged
    assert _FakeTimer.calls, "a browser open was scheduled off the main thread"
    assert opened == [f"http://127.0.0.1:{captured['port']}/"]


def test_run_web_skips_browser_when_disabled(monkeypatch: Any) -> None:
    import threading
    import webbrowser

    _capture_run(monkeypatch)
    opened: list[str] = []
    _FakeTimer.calls = []

    def fake_open(url: str, *args: Any, **kwargs: Any) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(webbrowser, "open", fake_open)
    monkeypatch.setattr(threading, "Timer", _FakeTimer)

    run_web(port=8099, open_browser=False)

    assert _FakeTimer.calls == []
    assert opened == []


def test_run_web_browser_open_failure_never_crashes(monkeypatch: Any) -> None:
    import threading
    import webbrowser

    _capture_run(monkeypatch)
    _FakeTimer.calls = []

    def _boom(url: str, *args: Any, **kwargs: Any) -> bool:
        raise RuntimeError("no browser here")

    monkeypatch.setattr(webbrowser, "open", _boom)
    monkeypatch.setattr(threading, "Timer", _FakeTimer)

    # The scheduled open raises, but run_web swallows it so the server still runs.
    run_web(port=8099, open_browser=True)
    assert _FakeTimer.calls, "the open was scheduled; its failure was swallowed"


def test_run_web_busy_port_falls_through_to_next_free(monkeypatch: Any) -> None:
    import socket

    captured = _capture_run(monkeypatch)

    busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    busy.bind(("127.0.0.1", 8099))
    busy.listen()
    try:
        run_web(port=8099, open_browser=False)
    finally:
        busy.close()

    assert captured["host"] == "127.0.0.1"
    assert captured["port"] != 8099
    assert 8099 < captured["port"] <= 8099 + 10
