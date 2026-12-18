"""Scope-enforced headless rendering for JavaScript-generated links."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from ...engine.scope import Scope, ScopeView
from ._html import extract_navigation_links

RequestPolicy = Callable[[str], Awaitable[bool]]
PageRenderer = Callable[[str, ScopeView, RequestPolicy], Awaitable[list[str] | None]]


async def render_links(
    url: str,
    scope: ScopeView | None = None,
    request_policy: RequestPolicy | None = None,
    *,
    timeout_ms: int = 8000,
    user_agent: str = "redirectible/0.1",
) -> list[str] | None:
    """Render a page while applying scope (and optional robots) to every request.

    The context route covers the main document, redirects, scripts, frames and
    subresources. The crawler supplies request_policy, which checks both the
    current scope and the cached robots rules for the request's origin. Direct
    HTTP(S) calls without a policy are restricted to their exact host. data:
    pages are allowed only for offline tests and cannot issue external requests.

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

    if effective_scope is not None and not effective_scope.allows(url):
        return []
    if request_policy is not None and not await request_policy(url):
        return []

    async def allowed(candidate: str) -> bool:
        if effective_scope is not None and not effective_scope.allows(candidate):
            return False
        if request_policy is not None:
            return await request_policy(candidate)
        if effective_scope is not None:
            return True
        # For a data: document, permit the document itself but no external
        # HTTP(S), file:, or other requests from scripts/subresources.
        return urlsplit(candidate).scheme.lower() == "data"

    try:
        async with async_playwright() as pw:
            try:
                browser = await pw.chromium.launch(headless=True)
            except Exception:
                return None

            try:
                context = await browser.new_context(
                    user_agent=user_agent,
                    service_workers="block",
                )
                try:
                    async def scope_guard(route: Any, request: Any) -> None:
                        if await allowed(request.url):
                            await route.continue_()
                        else:
                            await route.abort()

                    await context.route("**/*", scope_guard)
                    page = await context.new_page()
                    await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                    html = await page.content()
                finally:
                    await context.close()
            finally:
                await browser.close()
    except Exception:
        return None

    return extract_navigation_links(html)
