"""Scope-enforced headless rendering for JavaScript-generated links."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from ...engine.scope import Scope, ScopeView
from ._html import extract_navigation_links

PageRenderer = Callable[[str, ScopeView], Awaitable[list[str] | None]]


async def render_links(
    url: str,
    scope: ScopeView | None = None,
    *,
    timeout_ms: int = 8000,
    user_agent: str = "redirectible/0.1",
) -> list[str] | None:
    """Render an in-scope page and extract links without making off-scope requests.

    Every browser request (main document, redirects, scripts, frames and other
    subresources) passes through a context route that checks the same scope used
    by the HTTP crawler. When called directly without a scope, HTTP(S) pages are
    restricted to their exact host; data: pages are allowed only for offline tests
    and cannot issue external network requests.

    Returns None when Playwright/Chromium is unavailable or rendering fails.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return None

    effective_scope = scope
    parsed_start = urlsplit(url)
    if effective_scope is None and parsed_start.scheme in {"http", "https"}:
        try:
            effective_scope = Scope.resolve(url)
        except ValueError:
            return None

    if effective_scope is not None:
        if not effective_scope.allows(url):
            return []

        def allowed(candidate: str) -> bool:
            return effective_scope.allows(candidate)
    else:
        # For a data: document, permit the document itself but no external
        # HTTP(S), file:, or other requests from scripts/subresources.
        def allowed(candidate: str) -> bool:
            return urlsplit(candidate).scheme.lower() == "data"

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception:
                return None

            context = None
            try:
                context = await browser.new_context(
                    user_agent=user_agent,
                    service_workers="block",
                )

                async def scope_guard(route: object, request: object) -> None:
                    request_url = request.url  # type: ignore[attr-defined]
                    if allowed(request_url):
                        await route.continue_()  # type: ignore[attr-defined]
                    else:
                        await route.abort()  # type: ignore[attr-defined]

                await context.route("**/*", scope_guard)
                page = await context.new_page()
                await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                html = await page.content()
            finally:
                if context is not None:
                    await context.close()
                await browser.close()
    except Exception:
        return None

    return extract_navigation_links(html)
