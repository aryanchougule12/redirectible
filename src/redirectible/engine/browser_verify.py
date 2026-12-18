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


async def browser_check(
    request: ProbeRequest, *, timeout_ms: int = 8000
) -> BrowserResult:
    """Navigate with the exact initial request method, headers, and body.

    A one-shot route handler rewrites only the initial navigation request.
    Subsequent redirects remain browser-controlled and follow browser rules.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return BrowserResult(L3Outcome.SKIPPED, detail="playwright not installed")

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception as exc:  # noqa: BLE001 - browser binary unavailable
                return BrowserResult(L3Outcome.SKIPPED, detail=f"chromium unavailable: {exc}")
            try:
                page = await browser.new_page()
                first_request = True

                async def replay_initial_request(route: object) -> None:
                    nonlocal first_request
                    if first_request:
                        first_request = False
                        merged_headers = {
                            key.lower(): value
                            for key, value in route.request.headers.items()  # type: ignore[attr-defined]
                        }
                        merged_headers.update(
                            {key.lower(): value for key, value in request.headers.items()}
                        )
                        await route.continue_(  # type: ignore[attr-defined]
                            method=request.method,
                            headers=merged_headers,
                            post_data=request.body,
                        )
                        return
                    await route.continue_()  # type: ignore[attr-defined]

                await page.route("**/*", replay_initial_request)
                await page.goto(
                    request.url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                final_url = page.url
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001 - navigation failed after launch
        return BrowserResult(L3Outcome.FAILED, detail=str(exc))

    host = urlsplit(final_url).hostname
    return BrowserResult(L3Outcome.PASSED, final_host=host, detail=final_url)
