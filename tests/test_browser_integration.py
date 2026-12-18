"""Real Chromium checks for dangerous-scheme execution and inert Location redirects.

These tests are skipped when the optional Playwright Chromium binary is absent.
A dedicated CI job installs Chromium and runs them against the real browser.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode

import pytest
import uvicorn
from starlette.responses import Response

from redirectible.engine.browser_verify import browser_check
from redirectible.engine.inject import ProbeRequest
from redirectible.engine.scanner import _script_execution_payload
from redirectible.engine.verify import L3Outcome
from redirectible.lab.app import create_app


def _chromium_available() -> bool:
    """Return True only when Playwright and its Chromium executable are present."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as playwright:
            return Path(playwright.chromium.executable_path).is_file()
    except Exception:  # noqa: BLE001 - optional local browser may be unavailable
        return False


pytestmark = pytest.mark.skipif(
    not _chromium_available(),
    reason="real-browser regression requires the optional Playwright Chromium binary",
)


@asynccontextmanager
async def _live_lab() -> AsyncIterator[str]:
    """Run the lab on an ephemeral localhost port for a real browser."""
    app = create_app()

    @app.get("/browser-test/location-javascript")
    async def location_javascript(marker: str) -> Response:
        return Response(
            status_code=302,
            headers={"Location": _script_execution_payload(marker)},
        )

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.setblocking(False)
    port = listener.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="critical",
            access_log=False,
        )
    )
    task = asyncio.create_task(server.serve(sockets=[listener]))
    try:
        for _ in range(100):
            if server.started:
                break
            if task.done():
                await task
                raise RuntimeError("local lab exited during startup")
            await asyncio.sleep(0.05)
        if not server.started:
            raise TimeoutError("local lab did not start")
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(task, timeout=10)
        finally:
            listener.close()


async def test_chromium_observes_javascript_sink_execution_marker() -> None:
    marker = "real-browser-execution-marker"
    payload = _script_execution_payload(marker)
    async with _live_lab() as base:
        url = f"{base}/vuln/sink_dangerous?{urlencode({'next': payload})}"
        result = await browser_check(ProbeRequest(url=url, script_marker=marker))

    assert result.outcome is L3Outcome.PASSED
    assert result.script_executed is True
    assert result.final_host == "127.0.0.1"


async def test_chromium_does_not_execute_javascript_location_header() -> None:
    marker = "inert-location-marker"
    async with _live_lab() as base:
        url = (
            f"{base}/browser-test/location-javascript?"
            f"{urlencode({'marker': marker})}"
        )
        result = await browser_check(ProbeRequest(url=url, script_marker=marker))

    assert result.outcome is L3Outcome.FAILED
    assert result.script_executed is False
