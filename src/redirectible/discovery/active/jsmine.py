"""JavaScript miner.

Fetches the ``<script src>`` files referenced by the target page and extracts
URL-shaped literals from them, with extra weight on redirect sinks
(``location.href=``, ``window.open(``, ``.assign(``, ``.replace(``). It is a
heuristic: no JS is executed, so it reports *candidate* URLs for the scanner to
test, not confirmed redirects. Relative literals are resolved against the script
URL; off-scope results are dropped.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from urllib.parse import urljoin

from ...engine.probe import Fetcher, ProbeError
from ...engine.scope import ScopeView
from ._html import extract_script_srcs

# Redirect sinks whose string argument is a navigation target.
_SINKS = (
    re.compile(r"location\.href\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(r"window\.open\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(r"\.assign\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(r"\.replace\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(r"window\.location\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
)
# Bare absolute-URL string literals anywhere in the script.
_ABSOLUTE = re.compile(r"['\"](https?://[^'\"]+)['\"]", re.IGNORECASE)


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
    """Active URL discovery by mining referenced JavaScript."""

    fetcher: Fetcher
    key: str = "js"
    max_scripts: int = 50
    start_url: str | None = None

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

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        start = self._start(scope)
        page = await self._fetch_text(start)
        if page is None:
            return
        emitted: set[str] = set()
        scripts = extract_script_srcs(page)[: self.max_scripts]
        for raw_src in scripts:
            script_url = urljoin(start, raw_src)
            if not scope.allows(script_url):
                continue
            js = await self._fetch_text(script_url)
            if js is None:
                continue
            for literal in mine_js(js):
                resolved = urljoin(script_url, literal)
                if resolved not in emitted and scope.allows(resolved):
                    emitted.add(resolved)
                    yield resolved
