"""Concurrent JavaScript miner.

Fetches the script files referenced by the target page and extracts URL-shaped
literals, with extra weight on redirect sinks. JavaScript is not executed:
results are candidate URL references, not confirmed redirects. Script requests
are bounded by a per-source concurrency limit and the shared host rate limit.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from urllib.parse import urljoin

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView
from ._html import extract_script_srcs

# Redirect sinks whose string argument is a navigation target.
_SINKS = (
    re.compile(r"location\\.href\\s*=\\s*['\\"]([^'\\"]+)['\\"]", re.IGNORECASE),
    re.compile(r"window\\.open\\(\\s*['\\"]([^'\\"]+)['\\"]", re.IGNORECASE),
    re.compile(r"\\.assign\\(\\s*['\\"]([^'\\"]+)['\\"]", re.IGNORECASE),
    re.compile(r"\\.replace\\(\\s*['\\"]([^'\\"]+)['\\"]", re.IGNORECASE),
    re.compile(r"window\\.location\\s*=\\s*['\\"]([^'\\"]+)['\\"]", re.IGNORECASE),
)
# Bare absolute-URL string literals anywhere in the script.
_ABSOLUTE = re.compile(r"['\\"](https?://[^'\\"]+)['\\"]", re.IGNORECASE)


def _is_url_shaped(value: str) -> bool:
    low = value.strip().lower()
    return low.startswith(("http://", "https://", "//", "/")) or "://" in low


def mine_js(text: str) -> list[str]:
    """Every URL-shaped literal a script offers, sinks first, de-duplicated."""
    found: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        v = value.strip()
        if v and v not in seen and _is_url_shaped(v):
            seen.add(v)
            found.append(v)

    for pattern in _SINKS:
        for match in pattern.findall(text):
            add(match)
    for match in _ABSOLUTE.findall(text):
        add(match)
    return found


@dataclass
class JsMineSource:
    """Active URL discovery by concurrently mining referenced JavaScript."""

    fetcher: Fetcher
    key: str = "js"
    max_scripts: int = 50
    start_url: str | None = None
    concurrency: int = 8

    def __post_init__(self) -> None:
        if self.max_scripts < 1:
            raise ValueError("max_scripts must be at least 1")
        if self.concurrency < 1:
            raise ValueError("concurrency must be at least 1")

    def _start(self, scope: ScopeView) -> str:
        return self.start_url or f"https://{scope.query_domain}/"

    async def _fetch_text(self, url: str) -> str | None:
        try:
            response = await self.fetcher.fetch(url)
        except ProbeError:
            return None
        if response.status_code >= 400:
            return None
        return response.text

    async def _mine_script(
        self,
        start: str,
        raw_src: str,
        scope: ScopeView,
        semaphore: asyncio.Semaphore,
    ) -> tuple[str, list[str]]:
        script_url = urljoin(start, raw_src)
        if not scope.allows(script_url):
            return script_url, []
        async with semaphore:
            js = await self._fetch_text(script_url)
        if js is None:
            return script_url, []
        urls = [
            urljoin(script_url, literal)
            for literal in mine_js(js)
        ]
        return script_url, [url for url in urls if scope.allows(url)]

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        page = await self._fetch_text(start)
        if page is None:
            return

        scripts = extract_script_srcs(page)[: self.max_scripts]
        semaphore = asyncio.Semaphore(self.concurrency)
        active: set[asyncio.Task[tuple[str, list[str]]]] = {
            asyncio.create_task(self._mine_script(start, raw_src, scope, semaphore))
            for raw_src in scripts
        }
        emitted: set[str] = set()
        try:
            while active:
                done, active = await asyncio.wait(
                    active, return_when=asyncio.FIRST_COMPLETED
                )
                results = sorted((task.result() for task in done), key=lambda item: item[0])
                for _script_url, urls in results:
                    for url in urls:
                        if url not in emitted:
                            emitted.add(url)
                            yield url
        finally:
            pending = list(active)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
