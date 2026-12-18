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
from fastapi.responses import HTMLResponse, JSONResponse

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
    if stat.kind in {"reference", "crawl", "classification", "scan"}:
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
        return HTMLResponse(_INDEX_HTML)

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

_INDEX_HTML = """<!DOCTYPE html>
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
  @media (max-width: 900px) {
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
</header>
<main>
  <section id="left">
    <fieldset>
      <legend>target</legend>
      <input type="text" id="target" placeholder="target host, e.g. example.com" />
    </fieldset>
    <fieldset>
      <legend>sources</legend>
      <div class="row" id="sources"></div>
      <div class="row">
        <label><input type="checkbox" id="all" /> All</label>
        <label><input type="checkbox" id="passive_only" /> Passive only</label>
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
        <button id="start">Start</button>
        <button id="stop" disabled>Stop</button>
      </div>
    </fieldset>
    <div id="status">No run yet.</div>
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
    <button class="workspace-tab active" data-view="graph">Crawl graph</button>
    <button class="workspace-tab" data-view="references">Reference inventory</button>
    <button class="workspace-tab" data-view="crawl">Crawl inventory</button>
  </div>
  <div id="view-graph" class="workspace-view active">
    <div id="graph-toolbar">
      <input type="text" id="graph-search" placeholder="Find a URL and focus its node…" />
      <button id="graph-find">Find</button>
      <button id="graph-fit">Fit graph</button>
      <button id="graph-minus" title="Zoom out">−</button>
      <button id="graph-plus" title="Zoom in">+</button>
      <span id="graph-count" aria-live="polite">0 nodes · 0 links</span>
    </div>
    <div id="graph-stage">
      <canvas id="crawl-graph" aria-label="Interactive crawl graph. Drag to pan, scroll to zoom, click a node to inspect it."></canvas>
      <div id="graph-map-wrap">
        <div id="graph-map-label">OVERVIEW · click to navigate</div>
        <canvas id="graph-map"></canvas>
      </div>
      <div id="graph-help">Scroll: zoom · Drag: pan · Click: inspect · Double-click: focus branch</div>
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
        <div id="graph-details">Select a node to inspect its parent, depth, crawl decision, response and scan status.</div>
      </div>
      <div class="graph-card">
        <h3>Graph model</h3>
        <div id="graph-model" class="muted">Depth is link-hop distance from the seed. Shared URLs are represented by one node with multiple parent edges. References are recorded before crawl authorization.</div>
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
        <th>Referenced URL</th><th>Parent page</th><th>Depth</th><th>Scope</th>
        <th>Crawl decision</th><th>Reason</th>
      </tr></thead><tbody id="reference-rows"></tbody></table>
    </div>
    <div class="muted">A reference is an observed link, not proof that the destination was fetched or authorized. Repeated links from different parents remain separate edges.</div>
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
</section>
<script>
const SOURCES = __SOURCE_KEYS__;
const $ = (id) => document.getElementById(id);
const srcRow = $("sources");
for (const [key, label] of SOURCES) {
  const l = document.createElement("label");
  l.innerHTML = `<input type="checkbox" id="src_${key}" /> ${label}`;
  srcRow.appendChild(l);
}
let ws = null, startTime = 0, findings = [], timer = null;
let urlTotal = 0;
const URL_CAP = 1000;
const offscope = {};        // host -> {count, sample, promoting}
const OFFSCOPE_HOST_CAP = 300;
let offscopeFilter = "";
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
  const form = {
    target: $("target").value, authorized: $("authorized").checked,
    all: $("all").checked, passive_only: $("passive_only").checked,
    render: $("render").checked, fuzz: $("fuzz").checked,
    include_subdomains: $("include_subdomains").checked,
    max_urls: $("max_urls").value, max_depth: $("max_depth").value,
    rate: $("rate").value,
    concurrency: $("concurrency").value, workers: $("workers").value,
  };
  for (const [key] of SOURCES) form["src_" + key] = $("src_" + key).checked;
  return form;
}
function resetLive() {
  findings = []; $("findings").innerHTML = ""; $("log").textContent = "";
  $("detail").textContent = "Select a finding to see its evidence.";
  $("sources_live").innerHTML = '<span class="k">sources:</span> (waiting)';
  urlTotal = 0; $("urls").innerHTML = ""; $("urls-count").textContent = "0";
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
    btn.onclick = () => promote(host);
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
  $("start").disabled = false; $("stop").disabled = true;
  if (timer) { clearInterval(timer); timer = null; }
  renderStats();
}
$("start").onclick = () => {
  if (ws && ws.readyState === WebSocket.OPEN) return;
  resetLive(); confirmedCount = 0;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onopen = () => {
    startTime = performance.now();
    $("start").disabled = true; $("stop").disabled = false;
    timer = setInterval(renderStats, 500);
    ws.send(JSON.stringify(readForm()));
  };
  ws.onmessage = (ev) => onFrame(JSON.parse(ev.data));
  ws.onclose = () => { finish(); };
  ws.onerror = () => { setStatus("WebSocket error", true); finish(); };
};
$("stop").onclick = () => {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({action: "stop"}));
    setStatus("Stopping — draining in-flight candidates…");
  }
};
$("all").onchange = () => { if ($("all").checked) $("passive_only").checked = false; };
$("passive_only").onchange = () => { if ($("passive_only").checked) $("all").checked = false; };
$("offscope-filter").oninput = () => {
  offscopeFilter = $("offscope-filter").value.trim().toLowerCase();
  renderOffscope();
};
</script>
</body>
</html>
"""

_INDEX_HTML = _INDEX_HTML.replace(
    "__SOURCE_KEYS__",
    "[" + ",".join(f'["{k}","{label}"]' for k, label in _SOURCE_LABELS) + "]",
)
