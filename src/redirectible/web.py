"""Local web dashboard for redirectible (``redirectible web``).

A browser-based live UI, the companion to the Textual TUI. Like the TUI this is
a *front-end only*: it drives the existing streaming pipeline
(:func:`redirectible.engine.pipeline.run_hunt_stream`, via the shared
:data:`~redirectible.tui.HuntRunner`) and renders what the pipeline reports
through its callbacks. No scan logic lives here.

A FastAPI app serves one single-page dashboard (``GET /``) and a WebSocket
(``/ws``). The browser opens the socket, sends a start frame with the form
values, and the backend runs the pipeline and pushes events back as they
happen:

* ``source`` -- a discovery source just finished, with its in-scope URL count.
* ``funnel`` -- the discovery->candidate->scan funnel moved.
* ``finding`` -- a finding the instant the scanner produced it; confirmed ones
  (tier >= L2) carry their full evidence (payload, chain, impact, poc.md).
* ``progress`` -- the human progress lines the CLI prints.
* ``started`` / ``finished`` / ``error`` -- run lifecycle.

Stop is a ``{"action": "stop"}`` frame; it sets the pipeline's own graceful
``shutdown`` event (the same drain Ctrl-C triggers on the CLI), so a run stopped
mid-flight still returns a complete, uncorrupted result.

**Safety.** The server binds to ``127.0.0.1`` only -- never ``0.0.0.0`` -- so the
dashboard is reachable only from the machine it runs on. The authorized
acknowledgement is enforced before any run starts, in
:func:`config_from_form`, so a socket frame without it never touches the
network. The scope lock is unchanged: every run goes through the same scope gate
as ``hunt --stream``.
"""

from __future__ import annotations

import asyncio
import socket
import threading
import webbrowser
from collections.abc import Mapping
from typing import Any, cast

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .engine.finding import Finding
from .engine.pipeline import Stat
from .tui import (
    _SOURCE_LABELS,
    FindingFn,
    HuntRunner,
    ProgressFn,
    RunConfig,
    StatFn,
    live_hunt_runner,
)

__all__ = [
    "config_from_form",
    "create_web_app",
    "finding_frame",
    "run_web",
    "stat_frame",
]

#: Loopback only. The dashboard drives live scans against authorized targets; it
#: must never be exposed on a routable interface, so the bind address is fixed
#: here and the CLI offers no ``--host`` flag.
_BIND_HOST = "127.0.0.1"


def _as_bool(value: Any) -> bool:
    """Coerce a form value (bool, "true"/"on"/"1", or missing) to a bool."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "on", "yes"}
    return False


def _as_int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def config_from_form(form: Mapping[str, Any]) -> RunConfig:
    """Map the dashboard form to a :class:`RunConfig`, or raise ``ValueError``.

    The checkbox set maps onto the existing ``--sources`` selection exactly as
    the CLI and TUI do (via :func:`redirectible.cli._select_sources`): ``all``
    means every source, ``passive_only`` keeps only the passive archive sources,
    otherwise the per-source ticks decide. The Max-URLs / rate / concurrency /
    workers fields feed straight through to the crawler and scanner.

    The authorized acknowledgement is required here, so a run can never start
    without it: this is the one gate every entry point (socket or POST) shares.
    """
    from .cli import _select_sources

    target = str(form.get("target", "")).strip()
    if not target:
        raise ValueError("target host is required")
    if not _as_bool(form.get("authorized")):
        raise ValueError("authorized acknowledgement is required before a run")

    all_on = _as_bool(form.get("all"))
    passive_only = _as_bool(form.get("passive_only"))
    if all_on:
        csv: str | None = None  # None => every source, mirroring the CLI default
    else:
        raw_sources = form.get("sources")
        if isinstance(raw_sources, (list, tuple)):
            ticked = [str(s).strip() for s in raw_sources if str(s).strip()]
        elif isinstance(raw_sources, str) and raw_sources.strip():
            ticked = [s.strip() for s in raw_sources.split(",") if s.strip()]
        else:
            ticked = [
                key for key, _ in _SOURCE_LABELS if _as_bool(form.get(f"src_{key}"))
            ]
        csv = ",".join(ticked)

    try:
        keys = tuple(_select_sources(csv, passive_only=passive_only))
    except Exception as exc:  # unknown source key -> a form error, not a crash
        raise ValueError(str(exc)) from exc
    if not keys:
        raise ValueError("select at least one source")

    # Active fuzz is opt-in: off unless the box is ticked, so a normal run is
    # unchanged. The authorized gate above already guards it, and synthesis runs
    # only on in-scope hosts through the same scope lock.
    fuzz = None
    if _as_bool(form.get("fuzz")):
        from .cli import _build_fuzz

        fuzz = _build_fuzz(True, None, 2000, 400)

    # A depth of 0 in the form means "no hop ceiling" -> None (unbounded).
    depth = _as_int(form.get("max_depth"), 10)
    return RunConfig(
        target=target,
        sources=keys,
        max_urls=_as_int(form.get("max_urls"), 20000),
        max_depth=None if depth == 0 else depth,
        render=_as_bool(form.get("render")),
        rate=_as_float(form.get("rate"), 5.0),
        concurrency=_as_int(form.get("concurrency"), 8),
        workers=_as_int(form.get("workers"), 4),
        max_candidates=200,
        fuzz=fuzz,
        include_subdomains=_as_bool(form.get("include_subdomains")),
        exact_host=_as_bool(form.get("exact_host")),
    )


def _config_payload(config: RunConfig) -> dict[str, Any]:
    """The parsed config, as JSON the client (and the config endpoint) can read."""
    from .engine.scope import Scope

    # Resolve the effective scope exactly as the runner will, so the header shows
    # the operator the real reach of the run (exact host unless explicitly widened).
    scope = Scope.resolve(
        config.target,
        exact_host=config.exact_host,
        include_subdomains=config.include_subdomains,
    )
    return {
        "target": config.target,
        "scope": scope.describe(),
        "exact_host": not scope.subdomains_in_scope,
        "include_subdomains": scope.subdomains_in_scope,
        "sources": list(config.sources),
        "max_urls": config.max_urls,
        "max_depth": config.max_depth,
        "render": config.render,
        "rate": config.rate,
        "concurrency": config.concurrency,
        "workers": config.workers,
        "max_candidates": config.max_candidates,
        "fuzz": config.fuzz is not None and config.fuzz.enabled,
    }


def stat_frame(stat: Stat) -> dict[str, Any]:
    """Serialize pipeline telemetry without dropping crawler provenance."""
    if stat.kind == "source":
        return {"type": "source", "source": stat.source, "urls": stat.source_urls}
    if stat.kind == "url":
        return {"type": "url", "url": stat.url, "source": stat.source}
    if stat.kind == "offscope":
        from .engine.scope import _host_of

        return {
            "type": "offscope",
            "url": stat.url,
            "source": stat.source,
            "host": _host_of(stat.url),
        }
    if stat.kind == "scope":
        return {"type": "scope", "scope": stat.scope}
    if stat.kind in {"reference", "crawl", "classification", "candidate", "scan"}:
        return {
            "type": stat.kind,
            "url": stat.url,
            "source": stat.source,
            "depth": stat.depth,
            "parent_url": stat.parent_url,
            "scope_status": stat.scope_status,
            "crawl_status": stat.crawl_status,
            "reason": stat.reason,
            "http_status": stat.http_status,
            "content_type": stat.content_type,
            "links_found": stat.links_found,
            "reference_type": stat.reference_type,
            "candidate_status": stat.candidate_status,
            "scan_status": stat.scan_status,
            "param": stat.param,
            "priority": stat.priority,
            "family": stat.family,
            "synthetic": stat.synthetic,
        }
    return {
        "type": "funnel",
        "discovered": stat.discovered,
        "candidates": stat.candidates,
        "scanning": stat.scanning,
        "synth": stat.synth,
        "unreachable": stat.unreachable,
    }


def finding_frame(finding: Finding, index: int) -> dict[str, Any]:
    """A finding as a WebSocket frame, with full evidence for the detail pane.

    The table columns (severity, tier, target, param, surface, impact, canary)
    and the detail evidence (payload, redirect chain, impact detail, poc.md
    content) all travel in one frame, so clicking a row needs no round-trip.
    ``poc`` is rendered for confirmed findings exactly as the CLI's evidence
    bundle writes it.
    """
    from .report.poc import render_poc

    chain = [{"status": hop.status, "url": hop.url} for hop in finding.chain]
    impact = finding.impact
    return {
        "type": "finding",
        "index": index,
        "severity": finding.severity.label,
        "tier": finding.confidence_tier.name,
        "confirmed": finding.confirmed,
        "target": finding.target,
        "param": finding.param or "",
        "surface": finding.surface or "",
        "impact": impact.headline if impact is not None else "",
        "canary": finding.canary_seen,
        "synthetic": finding.synthetic,
        "detail": {
            "payload": finding.payload,
            "injection": finding.injection,
            "synthetic": finding.synthetic,
            "chain": chain,
            "impact_headline": impact.headline if impact is not None else "",
            "impact_detail": impact.detail if impact is not None else "",
            "poc": render_poc(finding) if finding.confirmed else "",
        },
    }


def create_web_app(runner: HuntRunner | None = None) -> FastAPI:
    """Build the dashboard FastAPI app.

    ``runner`` defaults to the network-backed
    :func:`~redirectible.tui.live_hunt_runner`; tests inject one that drives the
    in-process lab so the whole socket is exercisable offline.
    """
    hunt_runner: HuntRunner = runner or live_hunt_runner
    app = FastAPI(title="redirectible", docs_url=None, redoc_url=None)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(
            _INDEX_HTML,
            headers={"Cache-Control": "no-store, max-age=0"},
        )

    @app.get("/dashboard.js")
    def dashboard_javascript() -> Response:
        """Serve dashboard code as a same-origin asset (CSP-friendly, uncached)."""
        return Response(
            _DASHBOARD_JS,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, max-age=0"},
        )

    @app.post("/api/config")
    async def api_config(form: dict[str, Any]) -> JSONResponse:
        """Parse a form to a config without running it (checkbox->source mapping).

        Returns 400 when the form is invalid -- notably when the authorized box
        is unticked -- so the mapping and the authorization gate are testable
        without opening a socket.
        """
        try:
            config = config_from_form(form)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse(_config_payload(config))

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            start = await websocket.receive_json()
        except WebSocketDisconnect:
            return
        try:
            config = config_from_form(start if isinstance(start, dict) else {})
        except ValueError as exc:
            await websocket.send_json({"type": "error", "error": str(exc)})
            await websocket.close()
            return

        await _run_socket(websocket, config, hunt_runner)

    return app


async def _run_socket(
    websocket: Any, config: RunConfig, hunt_runner: HuntRunner
) -> None:
    """Drive one run over an accepted WebSocket, streaming events live.

    Pipeline callbacks are synchronous and run inside the pipeline's coroutines
    on this loop, so they enqueue frames (never awaiting the socket). A single
    sender task owns the socket and drains the queue, so every frame is sent in
    order from the moment it is produced -- this is the live stream.
    """
    events: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    shutdown = asyncio.Event()
    promotions: asyncio.Queue[str] = asyncio.Queue()
    finding_index = 0

    def on_finding(f: Finding) -> None:
        nonlocal finding_index
        events.put_nowait(finding_frame(f, finding_index))
        finding_index += 1

    def on_stat(s: Stat) -> None:
        events.put_nowait(stat_frame(s))

    def progress(line: str) -> None:
        events.put_nowait({"type": "progress", "line": line})

    async def receive() -> None:
        # The client's only inbound message is a graceful stop; a disconnect is
        # treated as a stop too, so the pipeline always drains cleanly.
        try:
            while True:
                msg = await websocket.receive_json()
                if not isinstance(msg, dict):
                    continue
                action = msg.get("action")
                if action == "stop":
                    shutdown.set()
                elif action == "promote":
                    url = msg.get("url")
                    if isinstance(url, str) and url:
                        promotions.put_nowait(url)
        except (WebSocketDisconnect, RuntimeError):
            shutdown.set()

    async def send() -> None:
        while True:
            frame = await events.get()
            if frame is None:
                return
            await websocket.send_json(frame)

    await websocket.send_json({"type": "started", "config": _config_payload(config)})

    recv_task = asyncio.create_task(receive())
    send_task = asyncio.create_task(send())
    try:
        result = await hunt_runner(
            config,
            on_finding=cast(FindingFn, on_finding),
            on_stat=cast(StatFn, on_stat),
            progress=cast(ProgressFn, progress),
            shutdown=shutdown,
            promotions=promotions,
        )
    except Exception as exc:  # surface in the UI, never 500 the socket
        events.put_nowait({"type": "error", "error": f"{type(exc).__name__}: {exc}"})
    else:
        recon = result.recon
        events.put_nowait(
            {
                "type": "finished",
                "findings": len(result.findings),
                "discovered": recon.discovered,
                "candidates": recon.candidates,
                "synth": recon.synth_candidates,
                "unreachable": recon.unreachable,
            }
        )
    finally:
        events.put_nowait(None)
        await send_task
        recv_task.cancel()
        try:
            await recv_task
        except (asyncio.CancelledError, Exception):
            pass
        try:
            await websocket.close()
        except RuntimeError:
            pass


#: How many consecutive ports to try (``port`` .. ``port + _PORT_SCAN - 1``)
#: before giving up, when the requested port is busy.
_PORT_SCAN = 11


def _find_free_port(start: int) -> int | None:
    """First free loopback port in ``[start, start + _PORT_SCAN)``, or ``None``.

    The bind test mirrors uvicorn's own bind (loopback, ``SO_REUSEADDR``) so a
    port this accepts is one uvicorn can then bind. There is a tiny race between
    the test and ``uvicorn.run`` on the same port; for a single local dashboard
    that is acceptable, and the printed URL still tells the operator where it
    landed.
    """
    for candidate in range(start, start + _PORT_SCAN):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((_BIND_HOST, candidate))
            except OSError:
                continue
            return candidate
    return None


def run_web(port: int = 8090, *, open_browser: bool = True) -> None:
    """Serve the dashboard on ``127.0.0.1:<port>`` (blocking).

    If ``port`` is busy, the next few ports are tried and the first free one is
    used; if none is free, this exits with a clear message. The chosen URL is
    always printed. When ``open_browser`` is set, a browser is opened at that URL
    shortly after the server starts, off the main thread so startup never
    blocks; a failure to open (headless box, no browser) is swallowed -- the
    printed URL is the fallback, and browser-opening never crashes the server.
    """
    import uvicorn

    chosen = _find_free_port(port)
    if chosen is None:
        raise SystemExit(
            f"redirectible: no free port in {port}-{port + _PORT_SCAN - 1} on "
            f"{_BIND_HOST}; pass --port to choose another."
        )
    url = f"http://{_BIND_HOST}:{chosen}/"
    print(f"redirectible dashboard \u2192 {url}", flush=True)

    if open_browser:

        def _open() -> None:
            try:
                webbrowser.open(url)
            except Exception:
                # Headless box, no browser, or a flaky opener: the printed URL is
                # the fallback. Opening the browser must never take down the server.
                pass

        threading.Timer(1.0, _open).start()

    uvicorn.run(create_web_app(), host=_BIND_HOST, port=chosen, log_level="warning")


# --- the single-page dashboard (dependency-light: inline HTML/CSS/JS) ---------

_INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>redirectible — live hunt</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace;
         background: #0e1116; color: #d6deeb; }
  header { padding: 10px 16px; border-bottom: 1px solid #263040;
           display: flex; align-items: baseline; gap: 12px; }
  header h1 { font-size: 16px; margin: 0; color: #7fd1ff; }
  header .sub { color: #6b7a90; font-size: 12px; }
  main { display: grid; grid-template-columns: 2fr 3fr; gap: 12px; padding: 12px; }
  fieldset { border: 1px solid #263040; border-radius: 6px; margin: 0 0 10px; padding: 10px; }
  legend { color: #6b7a90; padding: 0 6px; }
  label { display: inline-flex; align-items: center; gap: 4px; margin-right: 10px; }
  input[type=text], input[type=number] {
    background: #0b0e13; color: #d6deeb; border: 1px solid #263040;
    border-radius: 4px; padding: 5px 7px; font: inherit; }
  input[type=text] { width: 100%; }
  .nums input { width: 90px; }
  .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 8px; }
  .source-groups { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .source-group { min-width: 0; border: 1px solid #1d2938; border-radius: 4px; padding: 7px; }
  .source-group-title { color: #8d9bb0; font-size: 11px; margin-bottom: 6px; }
  .source-options { display: flex; flex-wrap: wrap; gap: 6px 10px; }
  .source-options label { margin: 0; white-space: nowrap; font-size: 12px; }
  .hint { color: #718198; font-size: 11px; margin-top: 6px; }
  #client-status { margin-left: auto; }
  #js-warning { margin: 8px 0; padding: 8px; border: 1px solid #7a2630; color: #ffb2b5; }
  button { font: inherit; border: 0; border-radius: 4px; padding: 7px 14px; cursor: pointer; }
  #start { background: #1f7a4d; color: #fff; }
  #stop { background: #7a2630; color: #fff; }
  button:disabled { opacity: 0.4; cursor: default; }
  #status { padding: 8px 10px; border: 1px solid #263040; border-radius: 6px; min-height: 20px; }
  #status.error { color: #ff9ca0; border-color: #7a2630; }
  .panel { border: 1px solid #263040; border-radius: 6px; padding: 8px 10px; margin-bottom: 10px; }
  .panel .k { color: #6b7a90; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 4px 6px; border-bottom: 1px solid #1a2230; font-size: 13px; }
  th { color: #6b7a90; position: sticky; top: 0; background: #0e1116; }
  tbody tr { cursor: pointer; }
  tbody tr:hover { background: #141b26; }
  tbody tr.sel { background: #16233a; }
  .sev-Critical { color: #ff6b6b; font-weight: 700; }
  .sev-High { color: #ff9f6b; }
  .sev-Medium { color: #ffd36b; }
  .sev-Low { color: #8aa0b8; }
  .inj { color: #ffd36b; border: 1px solid #5a4a1f; border-radius: 3px;
         padding: 0 4px; font-size: 11px; }
  #findings-wrap { max-height: 46vh; overflow: auto;
                   border: 1px solid #263040; border-radius: 6px; }
  #detail { white-space: pre-wrap; word-break: break-word; background: #0b0e13;
            border: 1px solid #263040; border-radius: 6px; padding: 10px; margin-top: 10px;
            max-height: 34vh; overflow: auto; color: #b9c7da; }
  #log { height: 120px; overflow: auto; background: #0b0e13; border: 1px solid #263040;
         border-radius: 6px; padding: 8px; color: #7f8ea3; font-size: 12px; }
  #urls-wrap { margin-top: 10px; border: 1px solid #263040; border-radius: 6px; }
  #urls-head { padding: 6px 10px; color: #6b7a90; border-bottom: 1px solid #1a2230;
               display: flex; justify-content: space-between; align-items: baseline; }
  #urls { max-height: 26vh; overflow: auto; padding: 4px 0; }
  .url-row { padding: 2px 10px; white-space: nowrap; overflow: hidden;
             text-overflow: ellipsis; font-size: 12px; color: #b9c7da; }
  .url-src { color: #7fd1ff; }
  #offscope-wrap { margin-top: 10px; border: 1px solid #3a2f1a; border-radius: 6px; }
  #offscope-head { padding: 6px 10px; color: #cbae6b; border-bottom: 1px solid #2a2415;
                   display: flex; justify-content: space-between; align-items: baseline;
                   gap: 8px; }
  #offscope-filter { background: #0b0e13; color: #d6deeb; border: 1px solid #263040;
                     border-radius: 4px; padding: 3px 6px; font: inherit; font-size: 12px;
                     width: 150px; }
  #offscope { max-height: 24vh; overflow: auto; padding: 4px 0; }
  .off-row { display: flex; align-items: center; justify-content: space-between;
             gap: 8px; padding: 3px 10px; font-size: 12px; color: #d6c9a8; }
  .off-host { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .off-n { color: #8a7a52; }
  .off-row button { background: #6b4e1f; color: #fff; padding: 3px 9px; font-size: 11px; }
  .off-row button:disabled { opacity: 0.5; }
  #workspace { margin: 0 12px 14px; border: 1px solid #263040; border-radius: 7px;
              background: #0e1116; }
  #workspace-tabs { display: flex; flex-wrap: wrap; gap: 6px; padding: 8px;
                    border-bottom: 1px solid #263040; }
  .workspace-tab { background: #151c27; color: #9eabc0; border: 1px solid #2a3546;
                   padding: 6px 12px; }
  .workspace-tab.active { background: #1b2a3d; border-color: #4b739b; color: #dceeff; }
  .workspace-view { display: none; padding: 10px; }
  .workspace-view.active { display: block; }
  #graph-toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 7px;
                    margin-bottom: 9px; }
  #graph-toolbar input { width: min(460px, 55vw); min-width: 220px; }
  #graph-toolbar button, .inventory-toolbar button { background: #1a2635; color: #c9d7e8;
                    border: 1px solid #33445a; padding: 5px 10px; }
  #graph-count, .muted { color: #78889e; font-size: 12px; }
  #graph-stage { position: relative; height: min(68vh, 760px); min-height: 440px;
                 overflow: hidden; border: 1px solid #263040; border-radius: 5px;
                 background: #090d13; }
  #crawl-graph { display: block; width: 100%; height: 100%; cursor: grab; touch-action: none; }
  #crawl-graph.dragging { cursor: grabbing; }
  #graph-map-wrap { position: absolute; right: 12px; bottom: 12px; padding: 5px;
                    border: 1px solid #33445a; border-radius: 5px;
                    background: rgba(11, 16, 24, .92); }
  #graph-map { display: block; width: 220px; height: 112px; cursor: crosshair; }
  #graph-map-label { color: #78889e; font-size: 10px; padding: 0 3px 3px; }
  #graph-help { position: absolute; left: 12px; bottom: 12px; color: #78889e;
                background: rgba(11, 16, 24, .88); padding: 6px 8px;
                border: 1px solid #263040; border-radius: 4px; font-size: 11px; }
  #graph-meta { display: grid; grid-template-columns: minmax(0,1fr) 340px; gap: 10px;
                margin-top: 9px; }
  .graph-card { min-width: 0; border: 1px solid #263040; border-radius: 5px;
                background: #0b0f15; padding: 9px; }
  .graph-card h3 { margin: 0 0 7px; color: #9eabc0; font-size: 12px; font-weight: 600; }
  #graph-details { white-space: pre-wrap; overflow-wrap: anywhere; color: #b9c7da;
                   font-size: 11px; max-height: 150px; overflow: auto; }
  .graph-legend { display: flex; flex-wrap: wrap; gap: 12px; color: #8d9bb0;
                  font-size: 11px; margin: 8px 2px 0; }
  .legend-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%;
                margin-right: 4px; }
  .inventory-toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px;
                       margin-bottom: 8px; }
  .inventory-toolbar input { width: min(480px, 60vw); }
  .inventory-wrap { max-height: 65vh; overflow: auto; border: 1px solid #263040;
                    border-radius: 5px; }
  .inventory-wrap table { min-width: 100%; }
  .inventory-wrap td { max-width: 430px; overflow-wrap: anywhere; vertical-align: top; }
  .inventory-wrap tbody tr { cursor: pointer; }
  .inventory-wrap tbody tr:hover { background: #141b26; }
  .status-pill { display: inline-block; border-radius: 3px; padding: 1px 5px;
                 background: #182434; color: #9fc8eb; font-size: 10px; }
  .candidate-summary { display: grid; grid-template-columns: repeat(6, minmax(90px, 1fr));
                       gap: 7px; margin: 8px 0; }
  .candidate-metric { border: 1px solid #263040; border-radius: 5px; padding: 7px 9px;
                      background: #0b0f15; }
  .candidate-metric strong { display: block; color: #dceeff; font-size: 18px; }
  .candidate-metric span { color: #78889e; font-size: 10px; text-transform: uppercase; }
  #candidate-status-filter { background: #0b0e13; color: #d6deeb; border: 1px solid #263040;
                             border-radius: 4px; padding: 5px 7px; font: inherit; }
  #candidate-detail { white-space: pre-wrap; overflow-wrap: anywhere; color: #b9c7da;
                      font-size: 11px; border: 1px solid #263040; border-radius: 5px;
                      padding: 8px; margin-top: 8px; max-height: 120px; overflow: auto; }
  @media (max-width: 900px) {
    .candidate-summary { grid-template-columns: repeat(3, minmax(90px, 1fr)); }
  }
    #graph-meta { grid-template-columns: 1fr; }
    #graph-stage { height: 58vh; }
  }
</style>
</head>
<body>
<header>
  <h1>redirectible</h1>
  <span class="sub">live open-redirect hunt · localhost only</span>
  <span class="sub" id="scope"></span>
  <span class="sub" id="client-status" aria-live="polite">client: loading /dashboard.js</span>
</header>
<main>
  <section id="left">
    <fieldset>
      <legend>target</legend>
      <input type="text" id="target" placeholder="target host, e.g. example.com" />
    </fieldset>
    <fieldset>
      <legend>sources</legend>
      <div class="source-groups">
        <div class="source-group">
          <div class="source-group-title">Passive archives · no direct target crawl</div>
          <div class="source-options" id="sources-passive">__PASSIVE_SOURCE_CHECKBOXES__</div>
        </div>
        <div class="source-group">
          <div class="source-group-title">Active discovery · sends requests in scope</div>
          <div class="source-options" id="sources-active">__ACTIVE_SOURCE_CHECKBOXES__</div>
        </div>
      </div>
      <div class="row">
        <label><input type="checkbox" id="all" /> All sources</label>
        <label><input type="checkbox" id="passive_only" /> Passive only</label>
      </div>
      <div class="hint">
        Passive: Wayback, Common Crawl, urlscan, OTX. Active: on-host crawl, sitemap and
        JavaScript mining.
      </div>
    </fieldset>
    <fieldset>
      <legend>limits</legend>
      <div class="row nums">
        <label>max URLs <input type="number" id="max_urls" value="20000" min="1" /></label>
        <label>max depth <input type="number" id="max_depth" value="10" min="0" /></label>
        <label>rate <input type="number" id="rate" value="5" step="0.5" min="0" /></label>
        <label>concurrency <input type="number" id="concurrency" value="8" min="1" /></label>
        <label>workers <input type="number" id="workers" value="4" min="1" /></label>
      </div>
    </fieldset>
    <fieldset>
      <legend>run</legend>
      <div class="row">
        <label><input type="checkbox" id="render" /> Headless render</label>
        <label
          title="Injects redirect params not observed on the target; findings labelled injected."
        ><input type="checkbox" id="fuzz" /> Active fuzz (inject redirect params)</label>
        <label
          title="Explicitly expand the scan scope to this host's subdomains."
        ><input type="checkbox" id="include_subdomains" /> Include subdomains</label>
        <label><input type="checkbox" id="authorized" /> I am authorized to test this target</label>
      </div>
      <div class="row">
        <button type="button" id="start">Start</button>
        <button type="button" id="stop" disabled>Stop</button>
      </div>
    </fieldset>
    <noscript>
      <div id="js-warning">
        JavaScript is disabled. Source options are visible, but Start, Stop, graph navigation
        and live updates require JavaScript. Enable JavaScript and refresh this page.
      </div>
    </noscript>
    <div id="status" role="status" aria-live="polite">No run yet.</div>
    <div class="panel" id="sources_live"><span class="k">sources:</span> (waiting)</div>
    <div class="panel" id="funnel"><span class="k">funnel:</span>
      discovered 0 &rarr; candidates 0 &rarr; scanning 0</div>
    <div class="panel" id="stats"><span class="k">elapsed</span> 0.0s</div>
    <div id="log"></div>
    <div id="urls-wrap">
      <div id="urls-head"><span class="k">discovered URLs</span>
        <span id="urls-count">0</span></div>
      <div id="urls"></div>
    </div>
    <div id="offscope-wrap">
      <div id="offscope-head">
        <span class="k">off-scope referenced (not crawled)</span>
        <input type="text" id="offscope-filter" placeholder="filter host…" />
        <span id="offscope-count">0</span>
      </div>
      <div id="offscope"></div>
    </div>
  </section>
  <section id="right">
    <div id="findings-wrap">
      <table>
        <thead><tr>
          <th>Sev</th><th>Tier</th><th>Target</th><th>Param</th>
          <th>Surface</th><th>Impact</th><th>Canary</th>
        </tr></thead>
        <tbody id="findings"></tbody>
      </table>
    </div>
    <div id="detail">Select a finding to see its evidence.</div>
  </section>
</main>
<section id="workspace">
  <div id="workspace-tabs">
    <button type="button" class="workspace-tab active" data-view="graph">Crawl graph</button>
    <button type="button" class="workspace-tab" data-view="references">Reference inventory</button>
    <button type="button" class="workspace-tab" data-view="crawl">Crawl inventory</button>
    <button type="button" class="workspace-tab" data-view="candidates">Candidate inventory</button>
  </div>
  <div id="view-graph" class="workspace-view active">
    <div id="graph-toolbar">
      <input type="text" id="graph-search" placeholder="Find a URL and focus its node…" />
      <button type="button" id="graph-find">Find</button>
      <button type="button" id="graph-fit">Fit graph</button>
      <button type="button" id="graph-minus" title="Zoom out">−</button>
      <button type="button" id="graph-plus" title="Zoom in">+</button>
      <span id="graph-count" aria-live="polite">0 nodes · 0 links</span>
    </div>
    <div id="graph-stage">
      <canvas id="crawl-graph"
        aria-label="Crawl graph: drag to pan, scroll to zoom, click to inspect."></canvas>
      <div id="graph-map-wrap">
        <div id="graph-map-label">OVERVIEW · click to navigate</div>
        <canvas id="graph-map"></canvas>
      </div>
      <div id="graph-help">Scroll: zoom · Drag: pan · Click: inspect ·
        Double-click: focus branch</div>
    </div>
    <div class="graph-legend">
      <span><i class="legend-dot" style="background:#50a8d8"></i>Queued / discovered</span>
      <span><i class="legend-dot" style="background:#36b878"></i>Expanded</span>
      <span><i class="legend-dot" style="background:#e1ae52"></i>Robots / limit blocked</span>
      <span><i class="legend-dot" style="background:#8593a6"></i>Off-scope / not crawled</span>
      <span><i class="legend-dot" style="background:#e36c70"></i>Failed</span>
      <span><i class="legend-dot" style="background:#b88ae8"></i>Scanning</span>
    </div>
    <div id="graph-meta">
      <div class="graph-card">
        <h3>Selected URL</h3>
        <div id="graph-details">Select a node to inspect its parent, depth, crawl
          decision, response and scan status.</div>
      </div>
      <div class="graph-card">
        <h3>Graph model</h3>
        <div id="graph-model" class="muted">Depth is link-hop distance from the seed.
          Shared URLs are represented by one node with multiple parent edges.
          References are recorded before crawl authorization.</div>
      </div>
    </div>
  </div>
  <div id="view-references" class="workspace-view">
    <div class="inventory-toolbar">
      <input type="text" id="reference-search" placeholder="Filter URL or parent URL…" />
      <span id="reference-count" class="muted">0 references</span>
    </div>
    <div class="inventory-wrap">
      <table><thead><tr>
        <th>Referenced URL</th><th>Parent page</th><th>Depth</th><th>Reference type</th>
        <th>Scope</th><th>Candidate shape</th><th>Crawl decision</th><th>Reason</th>
      </tr></thead><tbody id="reference-rows"></tbody></table>
    </div>
    <div class="muted">A reference is an observed link, not proof that the destination
      was fetched or authorized. Repeated links from different parents remain separate edges.</div>
  </div>
  <div id="view-crawl" class="workspace-view">
    <div class="inventory-toolbar">
      <input type="text" id="crawl-search" placeholder="Filter URL, status or reason…" />
      <span id="crawl-count" class="muted">0 URLs</span>
    </div>
    <div class="inventory-wrap">
      <table><thead><tr>
        <th>URL</th><th>Depth</th><th>HTTP</th><th>Content type</th>
        <th>Expansion</th><th>Candidate</th><th>Scan</th><th>Stop reason</th>
      </tr></thead><tbody id="crawl-rows"></tbody></table>
    </div>
  </div>
  <div id="view-candidates" class="workspace-view">
    <div class="candidate-summary">
      <div class="candidate-metric">
        <strong id="candidate-total">0</strong><span>Admitted</span>
      </div>
      <div class="candidate-metric">
        <strong id="candidate-queued">0</strong><span>Queued</span>
      </div>
      <div class="candidate-metric">
        <strong id="candidate-scanning">0</strong><span>Scanning</span>
      </div>
      <div class="candidate-metric">
        <strong id="candidate-completed">0</strong><span>Completed</span>
      </div>
      <div class="candidate-metric">
        <strong id="candidate-confirmed">0</strong><span>Confirmed</span>
      </div>
      <div class="candidate-metric">
        <strong id="candidate-limited">0</strong><span>Limit reached</span>
      </div>
    </div>
    <div class="inventory-toolbar">
      <input type="text" id="candidate-search"
        placeholder="Filter URL, parameter, source or reason…" />
      <select id="candidate-status-filter">
        <option value="all">All statuses</option>
        <option value="queued">Queued</option>
        <option value="scanning">Scanning</option>
        <option value="completed">Completed</option>
        <option value="unreachable">Unreachable</option>
        <option value="confirmed">Confirmed</option>
        <option value="limit_reached">Limit reached</option>
      </select>
      <span id="candidate-count" class="muted">0 candidates</span>
    </div>
    <div class="inventory-wrap">
      <table><thead><tr>
        <th>URL</th><th>Parameter</th><th>Family</th><th>Source</th>
        <th>Priority</th><th>Candidate</th><th>Scan</th><th>Finding</th>
      </tr></thead><tbody id="candidate-rows"></tbody></table>
    </div>
    <div id="candidate-detail">
      Select a candidate to inspect its graph node and any matching finding evidence.
    </div>
    <div class="muted">
      Each row is one URL + parameter pair. Only candidates admitted to the scan queue are
      counted as admitted; reference-only matches and out-of-scope URLs are excluded.
    </div>
  </div>
</section>
<script>
const SOURCES = __SOURCE_KEYS__;
const PASSIVE_SOURCE_KEYS = new Set(["w", "cc", "urlscan", "otx"]);
const $ = (id) => document.getElementById(id);

window.addEventListener("error", (event) => {
  const message = event && event.message ? event.message : "unknown runtime error";
  $("client-status").textContent = "client: error";
  setStatus("Dashboard JavaScript error: " + message, true);
});
window.addEventListener("unhandledrejection", (event) => {
  const reason = event && "reason" in event ? String(event.reason) : "unknown rejection";
  $("client-status").textContent = "client: error";
  setStatus("Dashboard async error: " + reason, true);
});

let ws = null, startTime = 0, findings = [], timer = null;
let runState = "idle";
let urlTotal = 0;
const URL_CAP = 1000;
const offscope = {};        // host -> {count, sample, promoting}
const OFFSCOPE_HOST_CAP = 300;
let offscopeFilter = "";

// The graph uses one node per canonical URL and one edge per observed
// parent->child reference. Rendering is canvas-based and culls to the viewport.
const graphNodes = new Map();
const graphEdges = [];
const graphEdgeKeys = new Set();
const graphGroups = new Map();
const graphGroupEdges = new Map();
const graphSpatialBuckets = new Map();
const graphReferences = [];
const candidateRows = new Map();
const CANDIDATE_DISPLAY_CAP = 500;
let inventoryTimer = 0;
const GRAPH_NODE_CAP = 100000;
const GRAPH_EDGE_CAP = 100000;
const INVENTORY_PAGE_CAP = 300;
let graphSequence = 0;
let graphSelected = null;
let graphHovered = null;
let graphCamera = {x: 40, y: 40, scale: 0.5};
let graphDrawFrame = 0;
let graphDragging = false;
let graphDragMoved = false;
let graphPointer = null;
let graphCameraAnimation = 0;
// Common multi-label public suffixes, so the confirm names the right domain
// for e.g. bbc.co.uk. The backend recomputes the registrable authoritatively
// (via the public suffix list) before anything is crawled; this is display only.
const MULTI_SUFFIX = new Set([
  "co.uk","org.uk","ac.uk","gov.uk","me.uk","ltd.uk","plc.uk","net.uk","sch.uk",
  "com.au","net.au","org.au","edu.au","gov.au","co.nz","org.nz","govt.nz",
  "co.in","net.in","org.in","gen.in","firm.in","co.jp","or.jp","ne.jp","go.jp",
  "com.br","com.cn","com.sg","com.hk","com.tr","co.za","co.kr","com.mx",
]);
function registrableOf(host) {
  const labels = (host || "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (MULTI_SUFFIX.has(lastTwo)) return labels.slice(-3).join(".");
  return lastTwo;
}

function setStatus(text, error) {
  const s = $("status"); s.textContent = text; s.classList.toggle("error", !!error);
}
function readForm() {
  return {
    target: $("target").value.trim(),
    authorized: $("authorized").checked,
    all: $("all").checked,
    passive_only: $("passive_only").checked,
    sources: SOURCES.filter(([key]) => $("src_" + key).checked).map(([key]) => key),
    render: $("render").checked,
    fuzz: $("fuzz").checked,
    include_subdomains: $("include_subdomains").checked,
    max_urls: $("max_urls").value,
    max_depth: $("max_depth").value,
    rate: $("rate").value,
    concurrency: $("concurrency").value,
    workers: $("workers").value
  };
}
function validateStart(form) {
  if (!form.target) {
    setStatus("Enter a target host or URL before starting.", true);
    $("target").focus();
    return false;
  }
  if (!form.authorized) {
    setStatus("Tick the authorization acknowledgement before starting.", true);
    $("authorized").focus();
    return false;
  }
  if (!form.all && !form.passive_only && !form.sources.length) {
    setStatus("Select at least one discovery source, or choose All sources.", true);
    $("sources-passive").scrollIntoView({block: "center"});
    return false;
  }
  const integerFields = [
    ["max_urls", 1, "Maximum URLs"],
    ["max_depth", 0, "Maximum depth"],
    ["concurrency", 1, "Concurrency"],
    ["workers", 1, "Workers"]
  ];
  for (const [id, minimum, label] of integerFields) {
    const value = Number($(id).value);
    if (!Number.isInteger(value) || value < minimum) {
      setStatus(label + " must be an integer of at least " + minimum + ".", true);
      $(id).focus();
      return false;
    }
  }
  const rate = Number(form.rate);
  if (!Number.isFinite(rate) || rate < 0) {
    setStatus("Rate must be a number greater than or equal to 0.", true);
    $("rate").focus();
    return false;
  }
  return true;
}
function resetLive() {
  findings = []; $("findings").innerHTML = ""; $("log").textContent = "";
  $("detail").textContent = "Select a finding to see its evidence.";
  candidateRows.clear();
  renderCandidates();
  $("candidate-detail").textContent =
    "Select a candidate to inspect its graph node and any matching finding evidence.";
  $("sources_live").innerHTML = '<span class="k">sources:</span> (waiting)';
  urlTotal = 0; $("urls").innerHTML = ""; $("urls-count").textContent = "0";
  resetCrawlGraph();
  $("reference-search").value = ""; $("crawl-search").value = ""; $("graph-search").value = "";
  for (const h of Object.keys(offscope)) delete offscope[h];
  $("offscope").innerHTML = ""; $("offscope-count").textContent = "0";
  renderFunnel({discovered: 0, candidates: 0, scanning: 0, synth: 0, unreachable: 0});
}
function addOffscope(fr) {
  const host = fr.host || "";
  if (!host) return;
  let e = offscope[host];
  if (!e) { e = offscope[host] = {count: 0, sample: fr.url, promoting: false}; }
  e.count++;
  renderOffscope();
}
function renderOffscope() {
  const wrap = $("offscope");
  let hosts = Object.keys(offscope).sort();
  const total = hosts.length;
  if (offscopeFilter) hosts = hosts.filter(h => h.includes(offscopeFilter));
  const shown = hosts.slice(0, OFFSCOPE_HOST_CAP);
  wrap.innerHTML = "";
  for (const host of shown) {
    const e = offscope[host];
    const row = document.createElement("div");
    row.className = "off-row";
    const left = document.createElement("span");
    left.className = "off-host";
    const plural = e.count === 1 ? "" : "s";
    left.innerHTML =
      `${esc(host)} <span class="off-n">— ${e.count} URL${plural}</span>`;
    const btn = document.createElement("button");
    btn.textContent = e.promoting ? "promoting…" : "Promote";
    btn.disabled = e.promoting;
    btn.type = "button";
    btn.addEventListener("click", () => promote(host));
    row.appendChild(left); row.appendChild(btn);
    wrap.appendChild(row);
  }
  let base;
  if (offscopeFilter) {
    base = `${shown.length} of ${total} hosts (filtered)`;
  } else if (total > shown.length) {
    base = `showing ${shown.length} of ${total} hosts`;
  } else {
    base = `${total} host${total === 1 ? "" : "s"}`;
  }
  $("offscope-count").textContent = base;
}
function promote(host) {
  const e = offscope[host];
  if (!e || e.promoting) return;
  const reg = registrableOf(host);
  const ok = confirm(
    "You are asserting you are authorized to actively test the entire domain *." +
    reg + " and will crawl it to depth 10. Proceed?");
  if (!ok) return;
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({action: "promote", url: e.sample}));
    e.promoting = true;
    renderOffscope();
  }
}
function addUrl(fr) {
  urlTotal++;
  const node = ensureGraphNode(fr.url, null, "");
  if (node) node.source = fr.source || node.source;
  scheduleGraphDraw();
  scheduleInventoryRender();
  const wrap = $("urls");
  const div = document.createElement("div");
  div.className = "url-row";
  div.innerHTML = `<span class="url-src">[${esc(fr.source) || "?"}]</span> ${esc(fr.url)}`;
  wrap.appendChild(div);
  while (wrap.children.length > URL_CAP) wrap.removeChild(wrap.firstChild);
  const shown = wrap.children.length;
  $("urls-count").textContent =
    urlTotal > shown ? `showing ${shown} of ${urlTotal}` : String(urlTotal);
  wrap.scrollTop = wrap.scrollHeight;
}
function graphGroupKey(url, depth) {
  let host = "unknown", firstPath = "/";
  try {
    const parsed = new URL(url);
    host = parsed.hostname;
    firstPath = parsed.pathname.split("/").filter(Boolean)[0] || "/";
  } catch (_) {}
  return String(depth) + "|" + host + "|" + firstPath;
}
function ensureGraphNode(url, depth, parentUrl) {
  if (!url || typeof url !== "string") return null;
  let node = graphNodes.get(url);
  if (!node) {
    if (graphNodes.size >= GRAPH_NODE_CAP) return null;
    node = {
      url: url, depth: Number.isInteger(depth) ? depth : -1, parentUrl: parentUrl || "",
      parentUrls: parentUrl ? [parentUrl] : [],
      source: "", scopeStatus: "", crawlStatus: "referenced", crawlReason: "",
      httpStatus: null, contentType: "", linksFound: 0, candidateStatus: "pending",
      scanStatus: "not_queued", param: "", sequence: graphSequence++,
      groupKey: "", bucketKey: "", x: 0, y: 0
    };
    graphNodes.set(url, node);
    layoutGraphNode(node, node.depth);
  } else if (Number.isInteger(depth) && (node.depth < 0 || depth < node.depth)) {
    node.depth = depth;
    layoutGraphNode(node, depth);
  }
  if (parentUrl) {
    node.parentUrl = node.parentUrl || parentUrl;
    if (!node.parentUrls.includes(parentUrl)) node.parentUrls.push(parentUrl);
  }
  scheduleGraphDraw();
  return node;
}
function removeGraphSpatialNode(node) {
  if (!node.bucketKey) return;
  const bucket = graphSpatialBuckets.get(node.bucketKey) || [];
  const filtered = bucket.filter(item => item !== node);
  if (filtered.length) graphSpatialBuckets.set(node.bucketKey, filtered);
  else graphSpatialBuckets.delete(node.bucketKey);
  node.bucketKey = "";
}
function addGraphSpatialNode(node) {
  node.bucketKey = Math.floor(node.x / 280) + "|" + Math.floor(node.y / 100);
  const bucket = graphSpatialBuckets.get(node.bucketKey) || [];
  bucket.push(node);
  graphSpatialBuckets.set(node.bucketKey, bucket);
}
function repackGraphGroup(group) {
  group.count = group.nodes.length;
  group.nodes.forEach((member, index) => {
    removeGraphSpatialNode(member);
    member.y = group.y + 34 + index * 22;
    addGraphSpatialNode(member);
  });
}
function layoutGraphNode(node, depth) {
  const d = Number.isInteger(depth) ? depth : -1;
  const key = graphGroupKey(node.url, d);
  if (node.groupKey === key) return;
  if (node.groupKey) {
    const previousGroup = graphGroups.get(node.groupKey);
    if (previousGroup) {
      previousGroup.nodes = previousGroup.nodes.filter(item => item !== node);
      repackGraphGroup(previousGroup);
    }
    removeGraphSpatialNode(node);
  }
  const group = graphGroups.get(key) || {
    key: key, depth: d, index: graphGroups.size, count: 0, nodes: [],
    x: 110 + Math.max(0, d) * 280, y: 100 + graphGroups.size * 210
  };
  if (!graphGroups.has(key)) graphGroups.set(key, group);
  node.groupKey = key;
  node.x = group.x;
  node.y = group.y + 34 + group.nodes.length * 22;
  group.nodes.push(node);
  group.count = group.nodes.length;
  addGraphSpatialNode(node);
}
function addGraphEdge(parentUrl, childUrl) {
  if (!parentUrl || !childUrl || graphEdges.length >= GRAPH_EDGE_CAP) return;
  const key = parentUrl + "\u0000" + childUrl;
  if (graphEdgeKeys.has(key)) return;
  const parent = ensureGraphNode(parentUrl, null, "");
  const child = ensureGraphNode(childUrl, null, parentUrl);
  if (!parent || !child) return;
  graphEdgeKeys.add(key);
  graphEdges.push({source: parentUrl, target: childUrl});
  const clusterKey = parent.groupKey + "\u0001" + child.groupKey;
  graphGroupEdges.set(clusterKey, (graphGroupEdges.get(clusterKey) || 0) + 1);
}
function onReferenceFrame(fr) {
  const node = ensureGraphNode(fr.url, Number.isInteger(fr.depth) ? fr.depth : null, fr.parent_url);
  if (!node) return;
  if (fr.parent_url) {
    const parentDepth = Number.isInteger(fr.depth) ? Math.max(0, fr.depth - 1) : null;
    ensureGraphNode(fr.parent_url, parentDepth, "");
    addGraphEdge(fr.parent_url, fr.url);
  }
  if (fr.scope_status) node.scopeStatus = fr.scope_status;
  if (fr.crawl_status && (
    !node.crawlStatus || node.crawlStatus === "referenced" ||
    node.crawlStatus === "queued" || node.crawlStatus === "already_scheduled"
  )) {
    node.crawlStatus = fr.crawl_status;
    node.crawlReason = fr.reason || node.crawlReason;
  }
  graphReferences.push({
    url: fr.url, parentUrl: fr.parent_url || "", depth: fr.depth,
    scopeStatus: fr.scope_status || "unknown", referenceType: fr.reference_type || "navigation"
  });
  scheduleInventoryRender();
  updateGraphCount();
  scheduleGraphDraw();
}
function onCrawlFrame(fr) {
  if (fr.crawl_status === "reference_limit") {
    log("reference inventory cap reached: " + fr.reason);
    return;
  }
  const node = ensureGraphNode(fr.url, Number.isInteger(fr.depth) ? fr.depth : null, fr.parent_url);
  if (!node) return;
  if (fr.scope_status) node.scopeStatus = fr.scope_status;
  if (fr.crawl_status) node.crawlStatus = fr.crawl_status;
  if (fr.reason) node.crawlReason = fr.reason;
  if (fr.http_status != null) node.httpStatus = fr.http_status;
  if (fr.content_type) node.contentType = fr.content_type;
  if (Number.isFinite(fr.links_found)) node.linksFound = fr.links_found;
  scheduleInventoryRender();
  updateSelectedDetails();
  scheduleGraphDraw();
}
function candidateKey(url, param) {
  return JSON.stringify([url || "", param || ""]);
}
function upsertCandidate(fr) {
  if (!fr.url) return;
  const key = candidateKey(fr.url, fr.param);
  const row = candidateRows.get(key) || {
    url: fr.url, param: fr.param || "", source: fr.source || "",
    priority: "", family: "", synthetic: false,
    candidateStatus: "queued", scanStatus: "not_started",
    findingStatus: "none", findingCount: 0, reason: "", lastUpdated: 0
  };
  if (fr.source) row.source = fr.source;
  if (fr.priority) row.priority = fr.priority;
  if (fr.family) row.family = fr.family;
  if (fr.candidate_status) row.candidateStatus = fr.candidate_status;
  if (fr.scan_status) row.scanStatus = fr.scan_status;
  if (fr.reason) row.reason = fr.reason;
  if (fr.synthetic) row.synthetic = true;
  row.lastUpdated = performance.now();
  candidateRows.set(key, row);
  renderCandidates();
}
function renderCandidates() {
  const all = Array.from(candidateRows.values());
  const admitted = all.filter(row => row.candidateStatus !== "limit_reached");
  $("candidate-total").textContent = String(admitted.length);
  const queued = admitted.filter(row => row.scanStatus === "not_started").length;
  const scanning = all.filter(row => row.scanStatus === "scanning").length;
  const completed = all.filter(row => row.scanStatus === "completed").length;
  const confirmed = all.filter(row => row.findingStatus === "confirmed").length;
  const limited = all.filter(row => row.candidateStatus === "limit_reached").length;
  $("candidate-queued").textContent = String(queued);
  $("candidate-scanning").textContent = String(scanning);
  $("candidate-completed").textContent = String(completed);
  $("candidate-confirmed").textContent = String(confirmed);
  $("candidate-limited").textContent = String(limited);

  const query = $("candidate-search").value.trim().toLowerCase();
  const filter = $("candidate-status-filter").value;
  const matched = all.filter(row => {
    const fields = [
      row.url, row.param, row.source, row.priority, row.family,
      row.candidateStatus, row.scanStatus, row.findingStatus, row.reason
    ];
    const text = fields.join(" ").toLowerCase();
    const statusMatch = filter === "all" ||
      (filter === "confirmed" ? row.findingStatus === "confirmed" :
       filter === "scanning" ? row.scanStatus === "scanning" :
       filter === "completed" ? row.scanStatus === "completed" :
       filter === "unreachable" ? row.scanStatus === "unreachable" :
       filter === "queued" ?
         row.scanStatus === "not_started" && row.candidateStatus !== "limit_reached" :
       row.candidateStatus === filter);
    return statusMatch && (!query || text.includes(query));
  }).sort((a, b) => b.lastUpdated - a.lastUpdated);
  const capNote = matched.length > CANDIDATE_DISPLAY_CAP ?
    " · showing latest " + CANDIDATE_DISPLAY_CAP : "";
  $("candidate-count").textContent = matched.length + " candidates" + capNote;
  const body = $("candidate-rows");
  body.innerHTML = "";
  for (const row of matched.slice(0, CANDIDATE_DISPLAY_CAP)) {
    const tr = document.createElement("tr");
    const tag = row.synthetic ? ' <span class="inj">injected</span>' : "";
    const param = row.param || "(endpoint / no parameter)";
    const finding = row.findingStatus === "confirmed" ? "confirmed" :
      row.findingStatus === "unconfirmed" ? "observed · unconfirmed" : "—";
    tr.innerHTML =
      "<td>" + esc(row.url) + "</td><td>" + esc(param) + tag + "</td>" +
      "<td>" + esc(row.family || "unknown") + "</td>" +
      "<td>" + esc(row.source || "unknown") + "</td>" +
      "<td>" + esc(row.priority || "—") + "</td>" +
      '<td><span class="status-pill">' + esc(row.candidateStatus) + "</span></td>" +
      '<td><span class="status-pill">' + esc(row.scanStatus) + "</span></td>" +
      "<td>" + esc(finding) + "</td>";
    tr.addEventListener("click", () => selectCandidate(row));
    body.appendChild(tr);
  }
}
function selectCandidate(row) {
  const node = graphNodes.get(row.url);
  if (node) {
    activateWorkspaceTab("graph");
    selectGraphNode(node, true);
  }
  const matching = findings.filter(item =>
    item && item.target === row.url && item.param === row.param
  );
  const latest = matching[matching.length - 1];
  const lines = [
    "URL: " + row.url,
    "Parameter: " + (row.param || "(endpoint / no parameter)"),
    "Source: " + (row.source || "unknown"),
    "Family: " + (row.family || "unknown"),
    "Priority: " + (row.priority || "unknown"),
    "Candidate: " + row.candidateStatus,
    "Scan: " + row.scanStatus,
    "Finding: " + row.findingStatus,
    "Reason: " + (row.reason || "—")
  ];
  $("candidate-detail").textContent = lines.join("\\n");
  if (latest) showDetail(latest);
}
function onCandidateFrame(fr) {
  upsertCandidate(fr);
}
function onClassificationFrame(fr) {
  const node = ensureGraphNode(fr.url, null, "");
  if (!node) return;
  node.candidateStatus = fr.candidate_status || "unknown";
  if (fr.reason) node.candidateReason = fr.reason;
  if (fr.param) node.param = fr.param;
  scheduleInventoryRender();
  updateSelectedDetails();
  scheduleGraphDraw();
}
function onScanFrame(fr) {
  const node = ensureGraphNode(fr.url, null, "");
  if (node) {
    node.scanStatus = fr.scan_status || "unknown";
    if (fr.param) node.param = fr.param;
    if (fr.reason) node.scanReason = fr.reason;
  }
  upsertCandidate({
    url: fr.url, param: fr.param || "", source: fr.source || "",
    scan_status: fr.scan_status || "unknown", reason: fr.reason || "",
    synthetic: Boolean(fr.synthetic)
  });
  scheduleInventoryRender();
  updateSelectedDetails();
  scheduleGraphDraw();
}
function statusColor(node) {
  const status = node.crawlStatus || "";
  if (status === "expanded" || status === "expanded_no_links" ||
      status === "redirect_response") return "#36b878";
  if (status === "robots_blocked" || status === "url_limit" || status === "depth_limit" ||
      status === "reference_limit" || status === "response_too_large" ||
      status === "unsupported_content_type") return "#e1ae52";
  if (status === "fetch_failed" || status === "http_error" ||
      status === "redirect_without_location") return "#e36c70";
  if (status === "not_crawled" || node.scopeStatus === "out_of_scope") return "#8593a6";
  if (node.scanStatus === "scanning") return "#b88ae8";
  return "#50a8d8";
}
function updateGraphCount() {
  $("graph-count").textContent = graphNodes.size + " nodes · " + graphEdges.length + " links";
}
function graphWorldBounds() {
  if (!graphGroups.size) return {minX: 0, maxX: 1000, minY: 0, maxY: 600};
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const group of graphGroups.values()) {
    minX = Math.min(minX, group.x);
    maxX = Math.max(maxX, group.x);
    minY = Math.min(minY, group.y);
    const groupBottom = group.y + 34 + Math.max(0, group.count - 1) * 22;
    maxY = Math.max(maxY, groupBottom);
  }
  return {minX: minX - 100, maxX: maxX + 180, minY: minY - 80, maxY: maxY + 100};
}
function graphStageSize() {
  const stage = $("graph-stage");
  return {width: stage.clientWidth || 800, height: stage.clientHeight || 500};
}
function visibleGraphNodes(left, top, right, bottom) {
  const result = [];
  const minBucketX = Math.floor(left / 280) - 1;
  const maxBucketX = Math.floor(right / 280) + 1;
  const minBucketY = Math.floor(top / 100) - 1;
  const maxBucketY = Math.floor(bottom / 100) + 1;
  for (let bx = minBucketX; bx <= maxBucketX; bx++) {
    for (let by = minBucketY; by <= maxBucketY; by++) {
      const bucket = graphSpatialBuckets.get(bx + "|" + by) || [];
      for (const node of bucket) {
        if (node.x >= left - 40 && node.x <= right + 40 &&
            node.y >= top - 40 && node.y <= bottom + 40) result.push(node);
      }
    }
  }
  return result;
}
function scheduleGraphDraw() {
  if (graphDrawFrame) return;
  graphDrawFrame = requestAnimationFrame(() => {
    graphDrawFrame = 0;
    drawCrawlGraph();
  });
}
function drawCrawlGraph() {
  const canvas = $("crawl-graph");
  if (!canvas || !canvas.clientWidth) return;
  const width = canvas.clientWidth, height = canvas.clientHeight;
  const dpr = window.devicePixelRatio || 1;
  if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#090d13";
  ctx.fillRect(0, 0, width, height);
  if (!graphNodes.size) {
    ctx.fillStyle = "#718198";
    ctx.font = "13px ui-monospace, monospace";
    ctx.fillText("Start a crawl to build the reference graph.", 22, 32);
    drawGraphMinimap();
    return;
  }
  const camera = graphCamera;
  const left = -camera.x / camera.scale;
  const top = -camera.y / camera.scale;
  const right = (width - camera.x) / camera.scale;
  const bottom = (height - camera.y) / camera.scale;
  ctx.save();
  ctx.translate(camera.x, camera.y);
  ctx.scale(camera.scale, camera.scale);
  if (camera.scale < 0.42) {
    for (const entry of graphGroupEdges.entries()) {
      const parts = entry[0].split("\u0001");
      const source = graphGroups.get(parts[0]), target = graphGroups.get(parts[1]);
      if (!source || !target) continue;
      const sy = source.y + 34 + Math.max(0, source.count - 1) * 11;
      const ty = target.y + 34 + Math.max(0, target.count - 1) * 11;
      if (Math.max(source.x, target.x) < left - 200 || Math.min(source.x, target.x) > right + 200 ||
          Math.max(sy, ty) < top - 100 || Math.min(sy, ty) > bottom + 100) continue;
      ctx.beginPath();
      ctx.moveTo(source.x + 9, sy);
      ctx.bezierCurveTo(source.x + 100, sy, target.x - 100, ty, target.x - 9, ty);
      ctx.strokeStyle = "rgba(91,129,165,0.22)";
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }
    for (const group of graphGroups.values()) {
      const y = group.y + 34 + Math.max(0, group.count - 1) * 11;
      if (group.x < left - 40 || group.x > right + 40 || y < top - 30 || y > bottom + 30) continue;
      ctx.beginPath();
      ctx.arc(group.x, y, Math.min(18, 6 + Math.log2(group.count + 1) * 2), 0, Math.PI * 2);
      ctx.fillStyle = "#3e86b5";
      ctx.fill();
      if (camera.scale > 0.13) {
        ctx.fillStyle = "#9eb1c8";
        ctx.font = "14px ui-monospace, monospace";
        const label = group.key.split("|").slice(1).join("/") + " · " + group.count;
        ctx.fillText(label.slice(0, 56), group.x + 18, y + 4);
      }
    }
  } else {
    for (const edge of graphEdges) {
      const source = graphNodes.get(edge.source), target = graphNodes.get(edge.target);
      if (!source || !target) continue;
      if ((source.x < left - 80 && target.x < left - 80) ||
          (source.x > right + 80 && target.x > right + 80) ||
          (source.y < top - 60 && target.y < top - 60) ||
          (source.y > bottom + 60 && target.y > bottom + 60)) continue;
      ctx.beginPath();
      ctx.moveTo(source.x + 5, source.y);
      ctx.bezierCurveTo(source.x + 100, source.y, target.x - 100, target.y, target.x - 5, target.y);
      ctx.strokeStyle = "rgba(91,129,165,0.28)";
      ctx.lineWidth = Math.max(0.7, 1 / camera.scale);
      ctx.stroke();
    }
    for (const node of visibleGraphNodes(left, top, right, bottom)) {
      const selected = graphSelected === node.url;
      const hovered = graphHovered === node.url;
      ctx.beginPath();
      ctx.arc(node.x, node.y, selected ? 7 : hovered ? 6 : 4.5, 0, Math.PI * 2);
      ctx.fillStyle = statusColor(node);
      ctx.fill();
      if (selected || hovered || node.candidateStatus === "qualified") {
        ctx.beginPath();
        ctx.arc(node.x, node.y, selected ? 11 : 8, 0, Math.PI * 2);
        ctx.strokeStyle = selected ? "#f2d27d" :
          (node.candidateStatus === "qualified" ? "#6fc7e8" : "#d4deeb");
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
      if (camera.scale > 0.78) {
        ctx.fillStyle = "#b9c7da";
        ctx.font = "12px ui-monospace, monospace";
        const label = node.url.length > 88 ? node.url.slice(0, 85) + "…" : node.url;
        ctx.fillText(label, node.x + 10, node.y + 4);
      }
    }
  }
  ctx.restore();
  drawGraphMinimap();
}
function drawGraphMinimap() {
  const canvas = $("graph-map");
  if (!canvas || !canvas.clientWidth) return;
  const width = canvas.clientWidth, height = canvas.clientHeight;
  const dpr = window.devicePixelRatio || 1;
  if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#0a1019";
  ctx.fillRect(0, 0, width, height);
  const bounds = graphWorldBounds();
  const spanX = Math.max(1, bounds.maxX - bounds.minX);
  const spanY = Math.max(1, bounds.maxY - bounds.minY);
  const sx = width / spanX, sy = height / spanY;
  for (const group of graphGroups.values()) {
    const x = (group.x - bounds.minX) * sx;
    const y = (group.y + 34 - bounds.minY) * sy;
    ctx.fillStyle = "#6099c3";
    ctx.fillRect(x, y, 2, 2);
  }
  const stage = graphStageSize();
  const viewLeft = (-graphCamera.x / graphCamera.scale - bounds.minX) * sx;
  const viewTop = (-graphCamera.y / graphCamera.scale - bounds.minY) * sy;
  const viewWidth = (stage.width / graphCamera.scale) * sx;
  const viewHeight = (stage.height / graphCamera.scale) * sy;
  ctx.strokeStyle = "#efcf79";
  ctx.lineWidth = 1;
  ctx.strokeRect(viewLeft, viewTop, Math.max(3, viewWidth), Math.max(3, viewHeight));
}
function animateGraphCamera(next) {
  if (graphCameraAnimation) cancelAnimationFrame(graphCameraAnimation);
  const from = {x: graphCamera.x, y: graphCamera.y, scale: graphCamera.scale};
  const started = performance.now(), duration = 360;
  function frame(now) {
    const t = Math.min(1, (now - started) / duration);
    const ease = 1 - Math.pow(1 - t, 3);
    graphCamera.x = from.x + (next.x - from.x) * ease;
    graphCamera.y = from.y + (next.y - from.y) * ease;
    graphCamera.scale = from.scale + (next.scale - from.scale) * ease;
    scheduleGraphDraw();
    if (t < 1) graphCameraAnimation = requestAnimationFrame(frame);
    else graphCameraAnimation = 0;
  }
  graphCameraAnimation = requestAnimationFrame(frame);
}
function fitCrawlGraph() {
  if (!graphNodes.size) return;
  const bounds = graphWorldBounds(), stage = graphStageSize();
  const spanX = Math.max(240, bounds.maxX - bounds.minX);
  const spanY = Math.max(220, bounds.maxY - bounds.minY);
  const fitScale = Math.min(
    (stage.width - 70) / spanX, (stage.height - 70) / spanY
  );
  const scale = Math.max(0.045, Math.min(0.8, fitScale));
  animateGraphCamera({
    x: (stage.width - spanX * scale) / 2 - bounds.minX * scale,
    y: (stage.height - spanY * scale) / 2 - bounds.minY * scale,
    scale: scale
  });
}
function focusGraphNode(node) {
  if (!node) return;
  const stage = graphStageSize();
  const scale = Math.max(0.85, graphCamera.scale);
  animateGraphCamera({
    x: stage.width / 2 - node.x * scale,
    y: stage.height / 2 - node.y * scale,
    scale: scale
  });
  graphSelected = node.url;
  updateSelectedDetails();
  scheduleGraphDraw();
}
function graphNodeAt(screenX, screenY) {
  const worldX = (screenX - graphCamera.x) / graphCamera.scale;
  const worldY = (screenY - graphCamera.y) / graphCamera.scale;
  if (graphCamera.scale < 0.42) {
    let groupBest = null, groupDistance = Infinity;
    for (const group of graphGroups.values()) {
      const gy = group.y + 34 + Math.max(0, group.count - 1) * 11;
      const dx = group.x - worldX, dy = gy - worldY;
      const dist = dx * dx + dy * dy;
      if (dist < 28 * 28 && dist < groupDistance) {
        groupBest = group.nodes[0] || null;
        groupDistance = dist;
      }
    }
    return groupBest;
  }
  let best = null, bestDistance = Infinity;
  const threshold = Math.max(12, 10 / graphCamera.scale);
  const bx = Math.floor(worldX / 280), by = Math.floor(worldY / 100);
  for (let dxBucket = -1; dxBucket <= 1; dxBucket++) {
    for (let dyBucket = -1; dyBucket <= 1; dyBucket++) {
      const bucket = graphSpatialBuckets.get((bx + dxBucket) + "|" + (by + dyBucket)) || [];
      for (const node of bucket) {
        const dx = node.x - worldX, dy = node.y - worldY;
        const dist = dx * dx + dy * dy;
        if (dist < threshold * threshold && dist < bestDistance) {
          best = node;
          bestDistance = dist;
        }
      }
    }
  }
  return best;
}
function updateSelectedDetails() {
  const node = graphSelected ? graphNodes.get(graphSelected) : null;
  if (!node) {
    $("graph-details").textContent =
      "Select a node to inspect its parent, depth, crawl decision, response and scan status.";
    return;
  }
  const children = graphEdges.filter(edge => edge.source === node.url).length;
  const parents = graphEdges.filter(edge => edge.target === node.url).length;
  const lines = [
    "URL: " + node.url,
    "Depth: " + (node.depth >= 0 ? node.depth : "unknown"),
    "Parents: " + (node.parentUrls.length ? node.parentUrls.join(" | ") : "seed / not recorded"),
    "Observed parent links: " + parents + " · Child links: " + children,
    "Scope: " + (node.scopeStatus || "unknown"),
    "Crawl: " + (node.crawlStatus || "unknown"),
    "Stop / decision reason: " + (node.crawlReason || "—"),
    "HTTP: " + (node.httpStatus == null ? "—" : node.httpStatus),
    "Content type: " + (node.contentType || "—"),
    "Links found: " + node.linksFound,
    "Candidate: " + (node.candidateStatus || "unknown"),
    "Scan: " + (node.scanStatus || "not queued"),
    "Parameter: " + (node.param || "—")
  ];
  $("graph-details").textContent = lines.join("\n");
}
function selectGraphNode(node, focus) {
  if (!node) return;
  graphSelected = node.url;
  updateSelectedDetails();
  scheduleGraphDraw();
  if (focus) focusGraphNode(node);
}
function renderReferenceTable() {
  const query = $("reference-search").value.trim().toLowerCase();
  const matched = graphReferences.filter(row => {
    const node = graphNodes.get(row.url);
    const text = row.url + " " + row.parentUrl + " " + row.scopeStatus + " " +
      (node ? node.crawlStatus + " " + node.crawlReason : "");
    return !query || text.toLowerCase().includes(query);
  });
  $("reference-count").textContent = matched.length + " references" +
    (graphReferences.length >= GRAPH_EDGE_CAP ? " · display capped" : "");
  const shown = matched.slice(-INVENTORY_PAGE_CAP).reverse();
  const body = $("reference-rows");
  body.innerHTML = "";
  for (const row of shown) {
    const node = graphNodes.get(row.url);
    const tr = document.createElement("tr");
    tr.innerHTML =
      "<td>" + esc(row.url) + "</td><td>" + esc(row.parentUrl || "—") + "</td>" +
      "<td>" + esc(row.depth) + "</td><td>" + esc(row.referenceType) + "</td>" +
      "<td>" + esc(row.scopeStatus) + "</td>" +
      "<td>" + esc(node ? node.candidateStatus : "pending") + "</td>" +
      "<td><span class=\"status-pill\">" +
      esc(node ? node.crawlStatus : "referenced") + "</span></td>" +
      "<td>" + esc(node ? node.crawlReason : "") + "</td>";
    tr.onclick = () => {
      const n = graphNodes.get(row.url);
      if (n) {
        activateWorkspaceTab("graph");
        selectGraphNode(n, true);
      }
    };
    body.appendChild(tr);
  }
}
function renderCrawlTable() {
  const query = $("crawl-search").value.trim().toLowerCase();
  const rows = Array.from(graphNodes.values()).filter(node => {
    const text = node.url + " " + node.crawlStatus + " " + node.crawlReason + " " +
      node.candidateStatus + " " + node.scanStatus + " " + node.contentType;
    return !query || text.toLowerCase().includes(query);
  }).sort((a, b) => b.sequence - a.sequence);
  $("crawl-count").textContent = rows.length + " URLs";
  const body = $("crawl-rows");
  body.innerHTML = "";
  for (const node of rows.slice(0, INVENTORY_PAGE_CAP)) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      "<td>" + esc(node.url) + "</td><td>" + esc(node.depth < 0 ? "—" : node.depth) + "</td>" +
      "<td>" + esc(node.httpStatus == null ? "—" : node.httpStatus) + "</td>" +
      "<td>" + esc(node.contentType || "—") + "</td>" +
      "<td>" + esc(node.crawlStatus || "unknown") + "</td>" +
      "<td>" + esc(node.candidateStatus || "pending") + "</td>" +
      "<td>" + esc(node.scanStatus || "not_queued") + "</td>" +
      "<td>" + esc(node.crawlReason || node.candidateReason || node.scanReason || "") + "</td>";
    tr.onclick = () => selectGraphNode(node, true);
    body.appendChild(tr);
  }
  if (rows.length > INVENTORY_PAGE_CAP) {
    const tr = document.createElement("tr");
    tr.innerHTML = "<td colspan=\"8\" class=\"muted\">Showing latest " +
      INVENTORY_PAGE_CAP + " rows. Use the filter to narrow the inventory.</td>";
    body.appendChild(tr);
  }
}
function activateWorkspaceTab(name) {
  document.querySelectorAll(".workspace-tab").forEach(button =>
    button.classList.toggle("active", button.dataset.view === name));
  document.querySelectorAll(".workspace-view").forEach(view =>
    view.classList.toggle("active", view.id === "view-" + name));
  if (name === "graph") scheduleGraphDraw();
  else if (name === "references") renderReferenceTable();
  else if (name === "crawl") renderCrawlTable();
  else if (name === "candidates") renderCandidates();
}
function scheduleInventoryRender() {
  if (inventoryTimer) return;
  inventoryTimer = window.setTimeout(() => {
    inventoryTimer = 0;
    if ($("view-references").classList.contains("active")) renderReferenceTable();
    if ($("view-crawl").classList.contains("active")) renderCrawlTable();
  }, 220);
}
function initCrawlGraph() {
  const canvas = $("crawl-graph");
  canvas.addEventListener("wheel", event => {
    event.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const px = event.clientX - rect.left, py = event.clientY - rect.top;
    const factor = Math.exp(-event.deltaY * 0.0012);
    const nextScale = Math.max(0.035, Math.min(4, graphCamera.scale * factor));
    const wx = (px - graphCamera.x) / graphCamera.scale;
    const wy = (py - graphCamera.y) / graphCamera.scale;
    graphCamera.x = px - wx * nextScale;
    graphCamera.y = py - wy * nextScale;
    graphCamera.scale = nextScale;
    scheduleGraphDraw();
  }, {passive: false});
  canvas.addEventListener("pointerdown", event => {
    if (event.button !== 0) return;
    graphDragging = true; graphDragMoved = false;
    graphPointer = {x: event.clientX, y: event.clientY};
    canvas.setPointerCapture(event.pointerId);
  });
  canvas.addEventListener("pointermove", event => {
    const rect = canvas.getBoundingClientRect();
    const px = event.clientX - rect.left, py = event.clientY - rect.top;
    if (graphDragging && graphPointer) {
      const dx = event.clientX - graphPointer.x, dy = event.clientY - graphPointer.y;
      if (Math.abs(dx) + Math.abs(dy) > 2) graphDragMoved = true;
      if (graphDragMoved) {
        graphCamera.x += dx; graphCamera.y += dy;
        graphPointer = {x: event.clientX, y: event.clientY};
        canvas.classList.add("dragging");
        scheduleGraphDraw();
      }
    } else {
      const node = graphNodeAt(px, py);
      graphHovered = node ? node.url : null;
      scheduleGraphDraw();
    }
  });
  canvas.addEventListener("pointerup", event => {
    if (!graphDragging) return;
    graphDragging = false; graphPointer = null;
    canvas.classList.remove("dragging");
    if (!graphDragMoved) {
      const rect = canvas.getBoundingClientRect();
      selectGraphNode(graphNodeAt(event.clientX - rect.left, event.clientY - rect.top), false);
    }
  });
  canvas.addEventListener("pointercancel", () => {
    graphDragging = false; graphPointer = null; canvas.classList.remove("dragging");
  });
  canvas.addEventListener("dblclick", event => {
    const rect = canvas.getBoundingClientRect();
    selectGraphNode(graphNodeAt(event.clientX - rect.left, event.clientY - rect.top), true);
  });
  $("graph-map").addEventListener("click", event => {
    if (!graphNodes.size) return;
    const rect = $("graph-map").getBoundingClientRect();
    const bounds = graphWorldBounds(), stage = graphStageSize();
    const wx = bounds.minX +
      ((event.clientX - rect.left) / rect.width) * (bounds.maxX - bounds.minX);
    const wy = bounds.minY +
      ((event.clientY - rect.top) / rect.height) * (bounds.maxY - bounds.minY);
    animateGraphCamera({
      x: stage.width / 2 - wx * graphCamera.scale,
      y: stage.height / 2 - wy * graphCamera.scale,
      scale: graphCamera.scale
    });
  });
  $("graph-fit").addEventListener("click", fitCrawlGraph);
  $("graph-plus").addEventListener("click", () => zoomGraphAtCenter(1.35));
  $("graph-minus").addEventListener("click", () => zoomGraphAtCenter(1 / 1.35));
  $("graph-find").addEventListener("click", findGraphUrl);
  $("graph-search").addEventListener("keydown", event => {
    if (event.key === "Enter") findGraphUrl();
  });
  $("reference-search").addEventListener("input", renderReferenceTable);
  $("crawl-search").addEventListener("input", renderCrawlTable);
  document.querySelectorAll(".workspace-tab").forEach(button =>
    button.addEventListener("click", () => activateWorkspaceTab(button.dataset.view)));
  window.addEventListener("resize", scheduleGraphDraw);
  scheduleGraphDraw();
}
function zoomGraphAtCenter(factor) {
  const stage = graphStageSize();
  const px = stage.width / 2, py = stage.height / 2;
  const wx = (px - graphCamera.x) / graphCamera.scale;
  const wy = (py - graphCamera.y) / graphCamera.scale;
  const scale = Math.max(0.035, Math.min(4, graphCamera.scale * factor));
  animateGraphCamera({x: px - wx * scale, y: py - wy * scale, scale: scale});
}
function findGraphUrl() {
  const query = $("graph-search").value.trim().toLowerCase();
  if (!query) return;
  let node = graphNodes.get($("graph-search").value.trim());
  if (!node) {
    node = Array.from(graphNodes.values()).find(item => item.url.toLowerCase().includes(query));
  }
  if (!node) {
    $("graph-model").textContent = "No discovered URL matches: " + $("graph-search").value.trim();
    return;
  }
  $("graph-model").textContent = "Focused " + node.url;
  selectGraphNode(node, true);
}
function resetCrawlGraph() {
  graphNodes.clear(); graphEdges.length = 0; graphEdgeKeys.clear();
  graphGroups.clear(); graphGroupEdges.clear(); graphSpatialBuckets.clear();
  graphReferences.length = 0;
  if (inventoryTimer) { clearTimeout(inventoryTimer); inventoryTimer = 0; }
  graphSequence = 0; graphSelected = null; graphHovered = null;
  graphCamera = {x: 40, y: 40, scale: 0.5};
  $("reference-rows").innerHTML = ""; $("crawl-rows").innerHTML = "";
  $("reference-count").textContent = "0 references";
  $("crawl-count").textContent = "0 URLs";
  $("candidate-search").value = "";
  $("candidate-status-filter").value = "all";
  $("graph-model").textContent =
    "Depth is hop distance from the seed. Shared URLs are represented by one node " +
    "with multiple parent edges. References are recorded before crawl authorization.";
  updateGraphCount(); updateSelectedDetails(); scheduleGraphDraw();
}

const funnelState = {discovered: 0, candidates: 0, scanning: 0, synth: 0, unreachable: 0};
function renderFunnel(f) {
  const synth = f.synth ? ` (+${f.synth} synth)` : "";
  const unreachable = f.unreachable ? ` &middot; ${f.unreachable} unreachable (skipped)` : "";
  $("funnel").innerHTML = `<span class="k">funnel:</span> discovered ${f.discovered}` +
    ` &rarr; candidates ${f.candidates}${synth} &rarr; scanning ${f.scanning}${unreachable}`;
}
const sourceCounts = {};
function renderSources() {
  const keys = Object.keys(sourceCounts).sort();
  const body = keys.length ? keys.map(k => `${k}=${sourceCounts[k]}`).join("  ") : "(waiting)";
  $("sources_live").innerHTML = `<span class="k">sources:</span> ${body}`;
}
let confirmedCount = 0;
function renderStats() {
  const elapsed = startTime ? (performance.now() - startTime) / 1000 : 0;
  const scanned = funnelState.scanning;
  const rate = elapsed > 0 ? (scanned / elapsed) : 0;
  $("stats").innerHTML = `<span class="k">elapsed</span> ${elapsed.toFixed(1)}s · ` +
    `${scanned} scanned (${rate.toFixed(1)}/s) · ${findings.length} findings ` +
    `(${confirmedCount} confirmed)`;
}
function addFinding(fr) {
  findings[fr.index] = fr;
  const candidate = candidateRows.get(candidateKey(fr.target, fr.param));
  if (candidate) {
    candidate.findingCount++;
    if (fr.confirmed) candidate.findingStatus = "confirmed";
    else if (candidate.findingStatus !== "confirmed") candidate.findingStatus = "unconfirmed";
    candidate.lastUpdated = performance.now();
    renderCandidates();
  }
  if (fr.confirmed) confirmedCount++;
  const tr = document.createElement("tr");
  const tag = fr.synthetic ? ' <span class="inj">injected</span>' : "";
  tr.innerHTML =
    `<td class="sev-${fr.severity}">${fr.severity}</td>` +
    `<td>${fr.tier}</td><td>${esc(fr.target)}</td>` +
    `<td>${esc(fr.param) || "-"}${tag}</td>` +
    `<td>${esc(fr.surface) || "-"}</td><td>${esc(fr.impact) || "-"}</td>` +
    `<td>${fr.canary ? "✓" : ""}</td>`;
  tr.onclick = () => { selectRow(tr); showDetail(fr); };
  $("findings").appendChild(tr);
  showDetail(fr);
  renderStats();
}
function selectRow(tr) {
  for (const r of $("findings").children) r.classList.remove("sel");
  tr.classList.add("sel");
}
function showDetail(fr) {
  const d = fr.detail;
  const chain = d.chain.map(h => `${h.status} ${h.url}`).join("\\n       ");
  let out = `${fr.severity}  ${fr.tier}  ${fr.target}\\n`;
  out += `param: ${fr.param || "-"}   surface: ${fr.surface || "-"}   injection: ${d.injection}\\n`;
  if (d.synthetic) out += `provenance: param INJECTED by scanner (not observed on target)\\n`;
  out += `payload: ${d.payload}\\n`;
  if (d.impact_headline) out += `impact: ${d.impact_headline}\\n`;
  if (d.impact_detail) out += `${d.impact_detail}\\n`;
  if (chain) out += `chain:  ${chain}\\n`;
  if (d.poc) out += `\\n--- poc.md ---\\n${d.poc}`;
  $("detail").textContent = out;
}
function esc(s) {
  return (s == null ? "" : String(s)).replace(/[&<>]/g,
    c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;"}[c]));
}
function log(line) {
  const el = $("log"); el.textContent += "· " + line + "\\n"; el.scrollTop = el.scrollHeight;
}
function onFrame(fr) {
  if (fr.type === "started") {
    setStatus("Hunting " + fr.config.target + " — " + fr.config.sources.join(", "));
    $("scope").textContent = fr.config.scope ? "scope: " + fr.config.scope : "";
  }
  else if (fr.type === "url") { addUrl(fr); }
  else if (fr.type === "reference") { onReferenceFrame(fr); }
  else if (fr.type === "crawl") { onCrawlFrame(fr); }
  else if (fr.type === "classification") { onClassificationFrame(fr); }
  else if (fr.type === "candidate") { onCandidateFrame(fr); }
  else if (fr.type === "scan") { onScanFrame(fr); }
  else if (fr.type === "offscope") { addOffscope(fr); }
  else if (fr.type === "scope") {
    $("scope").textContent = fr.scope ? "scope: " + fr.scope : "";
    log("scope widened: " + fr.scope);
  }
  else if (fr.type === "source") {
    if (fr.source) sourceCounts[fr.source] = fr.urls;
    renderSources();
  }
  else if (fr.type === "funnel") {
    Object.assign(funnelState, fr); renderFunnel(funnelState); renderStats();
  }
  else if (fr.type === "finding") { addFinding(fr); }
  else if (fr.type === "progress") { log(fr.line); }
  else if (fr.type === "finished") {
    finish();
    const synth = fr.synth ? ` (+${fr.synth} synth)` : "";
    const unreachable = fr.unreachable ? ` ${fr.unreachable} unreachable (skipped).` : "";
    setStatus(`Done — ${fr.findings} finding(s), ${confirmedCount} confirmed; ` +
      `${fr.discovered} discovered, ${fr.candidates} candidates${synth}.${unreachable}`);
  }
  else if (fr.type === "error") { finish(); setStatus("Failed: " + fr.error, true); }
}
function finish() {
  runState = "finished";
  $("start").disabled = false;
  $("stop").disabled = true;
  if (timer) { clearInterval(timer); timer = null; }
  renderStats();
}
function startHunt() {
  if (runState === "connecting" || runState === "running" || runState === "stopping") return;
  const form = readForm();
  if (!validateStart(form)) return;

  resetLive();
  confirmedCount = 0;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  runState = "connecting";
  $("start").disabled = true;
  $("stop").disabled = true;
  setStatus("Connecting to the local hunt service…");

  try {
    ws = new WebSocket(`${proto}://${location.host}/ws`);
  } catch (error) {
    setStatus("Could not create the WebSocket: " + String(error), true);
    finish();
    return;
  }

  ws.onopen = () => {
    if (runState !== "connecting" || !ws) return;
    runState = "running";
    startTime = performance.now();
    $("stop").disabled = false;
    timer = setInterval(renderStats, 500);
    try {
      ws.send(JSON.stringify(form));
    } catch (error) {
      setStatus("Could not send the run configuration: " + String(error), true);
      finish();
      ws.close();
    }
  };
  ws.onmessage = (event) => {
    try {
      onFrame(JSON.parse(event.data));
    } catch (error) {
      setStatus("Dashboard message error: " + String(error), true);
      finish();
      if (ws && ws.readyState === WebSocket.OPEN) ws.close();
    }
  };
  ws.onerror = () => {
    if (runState !== "finished") {
      setStatus(
        "WebSocket connection failed. Confirm redirectible is running, then refresh.",
        true
      );
      finish();
    }
  };
  ws.onclose = () => {
    if (runState === "connecting") {
      setStatus("Connection closed before the hunt started.", true);
    } else if (runState === "running" || runState === "stopping") {
      setStatus("Connection closed before a finished event was received.", true);
    }
    finish();
  };
}
function stopHunt() {
  if (runState !== "running" || !ws || ws.readyState !== WebSocket.OPEN) {
    setStatus("There is no active hunt to stop.", true);
    return;
  }
  try {
    runState = "stopping";
    $("stop").disabled = true;
    ws.send(JSON.stringify({action: "stop"}));
    setStatus("Stopping — draining in-flight candidates…");
  } catch (error) {
    setStatus("Could not send Stop: " + String(error), true);
    finish();
    ws.close();
  }
}
function syncSourcePresets() {
  const selected = SOURCES.filter(([key]) => $("src_" + key).checked).map(([key]) => key);
  $("all").checked = selected.length === SOURCES.length;
  $("passive_only").checked =
    selected.length === PASSIVE_SOURCE_KEYS.size &&
    selected.every(key => PASSIVE_SOURCE_KEYS.has(key));
}
$("start").addEventListener("click", startHunt);
$("stop").addEventListener("click", stopHunt);
$("all").addEventListener("change", () => {
  const checked = $("all").checked;
  $("passive_only").checked = false;
  for (const [key] of SOURCES) $("src_" + key).checked = checked;
  syncSourcePresets();
});
$("passive_only").addEventListener("change", () => {
  const checked = $("passive_only").checked;
  $("all").checked = false;
  for (const [key] of SOURCES) {
    $("src_" + key).checked = checked && PASSIVE_SOURCE_KEYS.has(key);
  }
  syncSourcePresets();
});
for (const [key] of SOURCES) {
  $("src_" + key).addEventListener("change", syncSourcePresets);
}
initCrawlGraph();
$("offscope-filter").addEventListener("input", () => {
  offscopeFilter = $("offscope-filter").value.trim().toLowerCase();
  renderOffscope();
});
$("candidate-search").addEventListener("input", renderCandidates);
$("candidate-status-filter").addEventListener("change", renderCandidates);
$("client-status").textContent = "client: ready";
</script>
</body>
</html>
"""

_INDEX_HTML = _INDEX_HTML.replace(
    "__SOURCE_KEYS__",
    "[" + ",".join(f'["{k}","{label}"]' for k, label in _SOURCE_LABELS) + "]",
)

_PASSIVE_SOURCE_KEYS = frozenset({"w", "cc", "urlscan", "otx"})


def _source_checkbox_markup(passive: bool) -> str:
    return "".join(
        f'<label><input type="checkbox" id="src_{key}" name="sources" value="{key}" /> '
        f"{label}</label>"
        for key, label in _SOURCE_LABELS
        if (key in _PASSIVE_SOURCE_KEYS) is passive
    )


_INDEX_HTML = _INDEX_HTML.replace(
    "__PASSIVE_SOURCE_CHECKBOXES__", _source_checkbox_markup(True)
).replace(
    "__ACTIVE_SOURCE_CHECKBOXES__", _source_checkbox_markup(False)
)

# Serve executable client code separately from the document. This avoids
# dependence on inline-script permissions and makes browser loading observable.
_SCRIPT_OPEN = "<script>" + chr(10)
_SCRIPT_CLOSE = chr(10) + "</script>"
_script_start = _INDEX_HTML.index(_SCRIPT_OPEN)
_script_body_start = _script_start + len(_SCRIPT_OPEN)
_script_end = _INDEX_HTML.index(_SCRIPT_CLOSE, _script_body_start)
_DASHBOARD_JS = _INDEX_HTML[_script_body_start:_script_end]
_INDEX_HTML = (
    _INDEX_HTML[:_script_start]
    + '<script src="/dashboard.js" defer></script>'
    + _INDEX_HTML[_script_end + len(_SCRIPT_CLOSE):]
)
