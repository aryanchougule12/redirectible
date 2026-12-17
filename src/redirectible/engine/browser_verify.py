"""The L3 rung: drive a real headless browser and see where it lands.

This is the strongest evidence short of L4: an actual browser engine parses the
URL and navigates, so no resolver assumption of ours is in the loop. It is
optional. Playwright + Chromium are an extra (``pip install
redirectible[browser]`` then ``playwright install chromium``); when either is
missing the check returns :data:`L3Outcome.SKIPPED` -- never ``FAILED`` -- so a
sandbox without a browser degrades gracefully instead of producing false
negatives.

The runner navigates the probe URL with redirects followed, waits for the
network to settle, and reports the final page's origin host. The caller (the
ladder) compares it to the canary host.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .verify import BrowserResult, L3Outcome


def playwright_available() -> bool:
    """True if the Playwright package imports. Whether a Chromium binary can
    actually launch is decided at navigation time (``browser_check`` returns
    SKIPPED if it cannot), since the package can be present with no browser."""
    try:
        import playwright.async_api  # noqa: F401
    except ImportError:
        return False
    return True


async def browser_check(url: str, *, timeout_ms: int = 8000) -> BrowserResult:
    """Navigate *url* in headless Chromium; report the final origin host.

    Any failure to even launch the browser is reported as SKIPPED (the browser
    is unavailable), not FAILED (which would wrongly deny a real finding).
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return BrowserResult(L3Outcome.SKIPPED, detail="playwright not installed")

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception as exc:  # noqa: BLE001 - no browser binary, etc.
                return BrowserResult(L3Outcome.SKIPPED, detail=f"chromium unavailable: {exc}")
            try:
                page = await browser.new_page()
                await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                final_url = page.url
            finally:
                await browser.close()
    except Exception as exc:  # noqa: BLE001 - navigation blew up after launch
        return BrowserResult(L3Outcome.FAILED, detail=str(exc))

    host = urlsplit(final_url).hostname
    return BrowserResult(L3Outcome.PASSED, final_host=host, detail=final_url)
