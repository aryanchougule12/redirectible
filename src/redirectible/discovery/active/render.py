"""Headless page rendering for the crawler (optional Playwright).

A :data:`PageRenderer` navigates one already-in-scope URL in a real headless
browser, lets its scripts run, and returns the raw link values present in the
*rendered* DOM -- the hrefs a single-page app writes in only after its
JavaScript executes, which the static regex extractor never sees. It returns
``None`` when no browser is available, so the crawler degrades to a static crawl
instead of hard-failing (mirroring the L3 browser check).

Scope is unaffected: the renderer is only ever called on a URL the crawler has
already admitted through the scope gate and robots, and every link it returns is
resolved and scope-filtered by the crawler before enqueue, exactly like a static
link. The browser may load a page's own sub-resources, but nothing off-scope is
ever *crawled* or *tested* on the strength of a rendered link.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from ._html import extract_links

#: Navigate *url* in a browser and return the raw link values in the rendered
#: DOM, or ``None`` when no browser is available (degrade to static crawl).
PageRenderer = Callable[[str], Awaitable[list[str] | None]]


async def render_links(url: str, *, timeout_ms: int = 8000) -> list[str] | None:
    """Render *url* in headless Chromium; return its rendered-DOM links.

    Returns ``None`` -- never raises for a missing browser -- when Playwright or
    a Chromium binary is unavailable, so the caller falls back to static crawling
    cleanly. A navigation that blows up *after* launch also yields ``None``: a
    render we could not complete must not be mistaken for a page with no links.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return None

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception:
                # No Chromium binary (package present, browser not installed).
                return None
            try:
                page = await browser.new_page()
                await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                html = await page.content()
            finally:
                await browser.close()
    except Exception:
        return None

    return extract_links(html)
