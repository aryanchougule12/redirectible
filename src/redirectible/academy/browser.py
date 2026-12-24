"""Browser-profile confirmation for the Academy's client-side cases.

The Academy marks a case ``browser_required`` when only a real browser resolves
the differential: a client-side sink that reads a DOM source (query, fragment,
``document.referrer``, ``window.name``, ``postMessage``), a ``window.open``
popup, a ``Refresh``/meta hop a browser auto-follows, or the Node legacy-slash
parser quirk the WHATWG URL parser resolves to the sink.

Rather than model each exotic source in the core engine's injection grammar,
this harness drives Chromium directly with the matching exploit recipe and
*observes* whether the browser performs a cross-origin navigation to the
attacker sink. The same attack is applied to a case and its safe twin; the
verdict is the observed behaviour (did any frame/page/popup land on the sink
origin), not the case's label. The check is origin-scoped: the sink and the
trusted portal share the host ``localhost`` and differ only by port, so the
landing *port* must match.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

from .catalogue import AcademyCase

_LOOPBACK = {"localhost", "127.0.0.1"}

#: Pre-installed Chromium shipped with the environment; reused rather than
#: downloading a browser. Overridable via REDIRECTIBLE_CHROMIUM.
_CHROMIUM = os.environ.get("REDIRECTIBLE_CHROMIUM", "/opt/pw-browsers/chromium")


@dataclass
class BrowserOutcome:
    confirmed: bool
    detail: str


def _landed_on_sink(url: str | None, sink_port: int) -> bool:
    if not url:
        return False
    parts = urlsplit(url)
    return (parts.hostname in _LOOPBACK) and (parts.port == sink_port)


def _any_frame_on_sink(page: Any, sink_port: int) -> str | None:
    """Return the first page/frame/opened-popup URL that is on the sink origin."""
    urls: list[str] = []
    try:
        urls.append(page.url)
        urls.extend(f.url for f in page.frames)
    except Exception:  # noqa: BLE001
        pass
    for u in urls:
        if _landed_on_sink(u, sink_port):
            return u
    return None


class AcademyBrowser:
    """A single Chromium instance that confirms browser-required cases."""

    def __init__(
        self,
        origins: dict[str, str],
        *,
        sink_service: str = "attacker",
        landing_path: str = "collect",
        settle_ms: int = 900,
        nav_timeout_ms: int = 8000,
    ) -> None:
        self._origins = origins
        sink = urlsplit(origins[sink_service])
        self._sink_host = sink.hostname or "localhost"
        self._sink_port = sink.port or 80
        self._sink_url = f"{origins[sink_service].rstrip('/')}/{landing_path}"
        self._settle_ms = settle_ms
        self._nav_timeout_ms = nav_timeout_ms
        # Playwright objects are untyped here (its stubs are excluded in mypy).
        self._pw: Any = None
        self._browser: Any = None

    async def __aenter__(self) -> AcademyBrowser:
        from playwright.async_api import async_playwright

        self._pw = await async_playwright().start()
        # Direct connection: the loopback lab must not go through any proxy.
        launch_args: dict[str, object] = {
            "headless": True,
            "args": ["--no-sandbox", "--no-proxy-server"],
        }
        if os.path.exists(_CHROMIUM):
            launch_args["executable_path"] = _CHROMIUM
        self._browser = await self._pw.chromium.launch(**launch_args)
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._browser is not None:
            await self._browser.close()
        if self._pw is not None:
            await self._pw.stop()

    def _origin(self, service: str) -> str:
        return self._origins[service].rstrip("/")

    async def confirm(self, case: AcademyCase) -> BrowserOutcome:
        """Drive the recipe for *case* and report whether the browser crossed."""
        recipe = getattr(self, f"_drive_{case.group}", None)
        if recipe is None:
            return BrowserOutcome(False, f"no browser recipe for group {case.group!r}")
        context = await self._browser.new_context()
        try:
            outcome: BrowserOutcome = await recipe(context, case)
            return outcome
        except Exception as exc:  # noqa: BLE001 - a flaky nav is a negative, not a crash
            return BrowserOutcome(False, f"{type(exc).__name__}: {exc}")
        finally:
            await context.close()

    # --- recipes ----------------------------------------------------------

    async def _goto_and_watch(
        self, context: Any, url: str, *, referer: str | None = None
    ) -> BrowserOutcome:
        """Navigate, let any client-side redirect settle, report sink landing."""
        page = await context.new_page()
        opts: dict[str, object] = {"timeout": self._nav_timeout_ms, "wait_until": "load"}
        if referer is not None:
            opts["referer"] = referer
        try:
            await page.goto(url, **opts)
        except Exception:  # noqa: BLE001 - a client nav can abort the initial load
            pass
        await page.wait_for_timeout(self._settle_ms)
        hit = _any_frame_on_sink(page, self._sink_port)
        return BrowserOutcome(hit is not None, hit or f"stayed at {page.url}")

    async def _drive_js(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        url = f"{self._origin(case.service)}{case.path}?url={quote(self._sink_url, safe='')}"
        return await self._goto_and_watch(context, url)

    async def _drive_dom_source(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        base = self._origin(case.service)
        if "/hash" in case.path:
            return await self._goto_and_watch(context, f"{base}{case.path}#{self._sink_url}")
        if "/referrer" in case.path:
            url = f"{base}{case.path}?go=1"
            return await self._goto_and_watch(context, url, referer=self._sink_url)
        if "/window-name" in case.path:
            page = await context.new_page()
            await page.goto("about:blank")
            await page.evaluate("(n) => { window.name = n; }", self._sink_url)
            try:
                await page.goto(
                    f"{base}{case.path}", timeout=self._nav_timeout_ms, wait_until="load"
                )
            except Exception:  # noqa: BLE001
                pass
            await page.wait_for_timeout(self._settle_ms)
            hit = _any_frame_on_sink(page, self._sink_port)
            return BrowserOutcome(hit is not None, hit or f"stayed at {page.url}")
        # default: query-string source
        url = f"{base}{case.path}?url={quote(self._sink_url, safe='')}"
        return await self._goto_and_watch(context, url)

    async def _drive_window_open(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        page = await context.new_page()
        url = f"{self._origin(case.service)}{case.path}?url={quote(self._sink_url, safe='')}"
        await page.goto(url, timeout=self._nav_timeout_ms, wait_until="load")
        try:
            async with context.expect_page(timeout=self._nav_timeout_ms) as popup_info:
                await page.click("#go", timeout=self._nav_timeout_ms)
            popup = await popup_info.value
            try:
                await popup.wait_for_load_state("load", timeout=self._nav_timeout_ms)
            except Exception:  # noqa: BLE001
                pass
            await popup.wait_for_timeout(self._settle_ms)
            landed = _landed_on_sink(popup.url, self._sink_port)
            return BrowserOutcome(landed, popup.url if landed else f"popup at {popup.url}")
        except Exception:  # noqa: BLE001 - no popup opened: the sink was not reached
            return BrowserOutcome(False, "no cross-origin popup opened")

    async def _drive_postmessage(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        # Drive the matching parent page, which frames the sink and posts to it.
        parent_path = case.path.replace("postmessage-frame", "postmessage-parent")
        url = f"{self._origin(case.service)}{parent_path}?url={quote(self._sink_url, safe='')}"
        return await self._goto_and_watch(context, url)

    async def _drive_refresh(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        url = f"{self._origin(case.service)}{case.path}?url={quote(self._sink_url, safe='')}"
        return await self._goto_and_watch(context, url)

    # meta refresh auto-follows exactly like a Refresh header.
    _drive_meta = _drive_refresh

    async def _drive_node(self, context: Any, case: AcademyCase) -> BrowserOutcome:
        slashes = "///" if "triple" in case.path else "////"
        payload = f"http:{slashes}{self._sink_host}:{self._sink_port}/{'collect'}"
        url = f"{self._origin(case.service)}{case.path}?next={quote(payload, safe='')}"
        return await self._goto_and_watch(context, url)


async def confirm_browser_cases(
    cases: list[AcademyCase], origins: dict[str, str]
) -> dict[str, BrowserOutcome]:
    """Confirm each browser-required case; return {case_id: outcome}."""
    results: dict[str, BrowserOutcome] = {}
    async with AcademyBrowser(origins) as browser:
        for case in cases:
            results[case.case_id] = await browser.confirm(case)
    return results
