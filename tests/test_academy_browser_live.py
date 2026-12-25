"""Live browser confirmation against a running Open Redirect Academy portal.

Exercises the Academy browser harness end to end in a real Chromium: a
client-side DOM sink must be confirmed by an observed cross-origin navigation
to the attacker sink, and its safe twin must not be. Needs only the Academy
portal (8181) and attacker sink (8183) plus Chromium, so it is independent of
the framework sidecars.

Skipped automatically when Chromium or the Academy portal/sink are not
reachable, so it is inert in the default CI and opt-in locally.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from redirectible.academy.browser import confirm_browser_cases
from redirectible.academy.catalogue import ACADEMY_CASES, DEFAULT_SERVICE_ORIGINS


def _port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    import os

    pinned = os.environ.get("REDIRECTIBLE_CHROMIUM", "/opt/pw-browsers/chromium")
    if Path(pinned).exists():
        return True
    try:
        with sync_playwright() as pw:
            return Path(pw.chromium.executable_path).is_file()
    except Exception:  # noqa: BLE001 - optional local browser may be unavailable
        return False


_ACADEMY_UP = _port_open("localhost", 8181) and _port_open("localhost", 8183)

pytestmark = [
    pytest.mark.skipif(not _chromium_available(), reason="Chromium not installed"),
    pytest.mark.skipif(
        not _ACADEMY_UP, reason="Academy portal (8181) / sink (8183) not reachable"
    ),
]


async def test_browser_confirms_dom_sink_and_spares_its_safe_twin() -> None:
    cases = [ACADEMY_CASES["dom-js-href"], ACADEMY_CASES["safe-js-sink"]]
    outcomes = await confirm_browser_cases(cases, DEFAULT_SERVICE_ORIGINS)

    # The unvalidated client-side sink navigates cross-origin to the attacker.
    assert outcomes["dom-js-href"].confirmed is True
    assert "8183" in outcomes["dom-js-href"].detail
    # The validated twin only accepts same-origin paths: no cross navigation.
    assert outcomes["safe-js-sink"].confirmed is False


async def test_browser_confirms_fragment_source() -> None:
    # A DOM source that cannot be expressed as a plain URL navigation: the
    # payload rides in the fragment and the harness drives it correctly.
    outcomes = await confirm_browser_cases(
        [ACADEMY_CASES["dom-fragment"]], DEFAULT_SERVICE_ORIGINS
    )
    assert outcomes["dom-fragment"].confirmed is True
