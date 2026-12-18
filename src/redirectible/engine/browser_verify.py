"""The L3 rung: replay the original probe in a real headless browser.

The first navigation request is rewritten to preserve the probe's HTTP method,
headers, and body. Chromium then handles redirects itself.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .inject import ProbeRequest
from .verify import BrowserResult, L3Outcome


def playwright_available() -> bool:
    """True if the Playwright package imports."""
    try:
        import playwright.async_api  # noqa: F401
    except ImportError:
        return False
    return True


_SENSITIVE_HEADER_MARKERS = (
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "authorization",
    "cookie",
    "token",
    "secret",
    "session",
    "api-key",
    "apikey",
    "credential",
)


_NETWORK_MANAGED_HEADERS = frozenset(
    {"host", "content-length", "connection", "transfer-encoding"}
)


def _has_sensitive_headers(headers: dict[str, str]) -> bool:
    return any(
        marker in name.lower()
        for name in headers
        for marker in _SENSITIVE_HEADER_MARKERS
    )


async def browser_check(
    request: ProbeRequest, *, timeout_ms: int = 8000
) -> BrowserResult:
    """Replay the probe method/body and safe headers in a real browser.

    Playwright carries route header overrides across redirects. To prevent
    credentials from leaking to the off-site destination, probes containing
    authentication/session headers are explicitly skipped at L3. Network-owned
    headers are also excluded from overrides because the browser must generate
    them for its own navigation.
    """
    if _has_sensitive_headers(request.headers):
        return BrowserResult(
            L3Outcome.SKIPPED,
            detail=(
                "browser replay skipped: auth/session headers are not forwarded "
                "across redirects"
            ),
        )
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return BrowserResult(L3Outcome.SKIPPED, detail="playwright not installed")

    script_executed = False
    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception as exc:  # noqa: BLE001 - browser binary unavailable
                return BrowserResult(L3Outcome.SKIPPED, detail=f"chromium unavailable: {exc}")
            try:
                page = await browser.new_page()
                first_request = True
                initial_parts = urlsplit(request.url)
                initial_origin = (
                    initial_parts.scheme.lower(),
                    (initial_parts.hostname or "").lower(),
                    initial_parts.port,
                )
                injected_header_names = {name.lower() for name in request.headers}

                async def replay_probe_request(route: object) -> None:
                    nonlocal first_request
                    route_request = route.request  # type: ignore[attr-defined]
                    route_parts = urlsplit(route_request.url)
                    route_origin = (
                        route_parts.scheme.lower(),
                        (route_parts.hostname or "").lower(),
                        route_parts.port,
                    )
                    merged_headers = {
                        key.lower(): value
                        for key, value in route_request.headers.items()
                        if key.lower() not in _NETWORK_MANAGED_HEADERS
                    }
                    if first_request:
                        first_request = False
                        merged_headers.update(
                            {key.lower(): value for key, value in request.headers.items()}
                        )
                        await route.continue_(  # type: ignore[attr-defined]
                            method=request.method,
                            headers=merged_headers,
                            post_data=request.body,
                        )
                        return

                    if route_origin != initial_origin:
                        # Playwright route header overrides can persist over
                        # redirects. Remove every probe-supplied header from
                        # cross-origin requests; browser-native headers remain.
                        for name in injected_header_names:
                            merged_headers.pop(name, None)
                    await route.continue_(  # type: ignore[attr-defined]
                        headers=merged_headers
                    )

                await page.route("**/*", replay_probe_request)
                await page.goto(
                    request.url,
                    wait_until="networkidle",
                    timeout=timeout_ms,
                )
                final_url = page.url
                if request.script_marker is not None:
                    try:
                        script_executed = bool(
                            await page.evaluate(
                                "marker => document.documentElement?.getAttribute("
                                "'data-redirectible-executed') === marker",
                                request.script_marker,
                            )
                        )
                    except Exception:  # noqa: BLE001 - missing DOM proof is a negative result
                        script_executed = False
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001 - navigation failed after launch
        return BrowserResult(L3Outcome.FAILED, detail=str(exc))

    host = urlsplit(final_url).hostname
    if request.script_marker is not None and not script_executed:
        return BrowserResult(
            L3Outcome.FAILED,
            final_host=host,
            detail="script execution marker was not observed in the final DOM",
        )
    return BrowserResult(
        L3Outcome.PASSED,
        final_host=host,
        detail=final_url,
        script_executed=script_executed,
    )
