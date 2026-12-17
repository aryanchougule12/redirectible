"""Tiny, dependency-free extractors for links and script srcs in HTML.

Regex-based on purpose: the crawler only needs hrefs/actions to enqueue and
script srcs to hand to the JS miner, not a full DOM. Values are returned raw
(still relative, still percent-encoded); the caller resolves and scope-filters.
"""

from __future__ import annotations

import re

# href="..." / href='...' on <a>/<area>/<link>, and action="..." on <form>.
_LINK = re.compile(r"(?:href|action)\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# <script ... src="...">
_SCRIPT_SRC = re.compile(r"<script[^>]*?\ssrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)


def _clean(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        v = value.strip()
        # Skip in-page and non-navigational schemes.
        if not v or v.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def extract_links(html: str) -> list[str]:
    """Href/action targets worth following, in document order, de-duplicated."""
    return _clean(_LINK.findall(html))


def extract_script_srcs(html: str) -> list[str]:
    """``<script src>`` values, in document order, de-duplicated."""
    return _clean(_SCRIPT_SRC.findall(html))
