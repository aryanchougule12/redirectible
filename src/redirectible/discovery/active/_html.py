"""Tiny, dependency-free extractors for links and script srcs in HTML.

Regex-based on purpose: the crawler needs candidate URLs to enqueue and script
srcs to hand to the JS miner, not a full DOM. Values are returned raw (still
relative, still percent-encoded); the caller resolves and scope-filters, so the
scope gate is the safety net for anything speculative this pulls out.

Real sites rarely spell every link in an ``<a href>``: navigation is built by
JavaScript, and URLs hide in inline ``<script>`` JSON blobs. So beyond the
classic ``href``/``action`` attributes, this also reads ``src`` on frames,
common URL-bearing ``data-*`` attributes, every absolute ``http(s)`` URL in the
document (including inside scripts), and conservative root-relative paths inside
quotes. The downstream scope + candidate filters drop the noise this admits.
"""

from __future__ import annotations

import re

# href="..." / href='...' on <a>/<area>/<link>, and action="..." on <form>.
_ATTR_LINK = re.compile(r"(?:href|action)\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# src="..." on <iframe>/<frame> (navigable sub-documents, unlike <img>/<script>).
_FRAME_SRC = re.compile(
    r"<(?:iframe|frame)[^>]*?\ssrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE
)
# Common URL-bearing data attributes used by JS nav (data-href/data-url/data-link).
_DATA_ATTR = re.compile(r"\bdata-(?:href|url|link)\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# Any absolute http(s) URL anywhere in the document, including inside inline
# <script>/JSON. The scope filter downstream is the safety net for off-scope hits.
_ABS_URL = re.compile(r"https?://[^\s'\"<>()]+", re.IGNORECASE)
# Root-relative paths inside quotes (inline JSON/JS): "/foo/bar". Conservative --
# must start with '/' then an alnum/underscore -- so "//", "/" and "/ " are skipped.
_ROOT_REL = re.compile(r"['\"](/[A-Za-z0-9_][^'\"\s<>]*)['\"]")

# <script ... src="...">
_SCRIPT_SRC = re.compile(r"<script[^>]*?\ssrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)

# Trailing punctuation an unquoted absolute URL in prose tends to pick up.
_URL_TRAILING = ".,;:!?"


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
    """Candidate URLs worth following, in document order, de-duplicated.

    Reads ``href``/``action``, frame ``src``, URL-bearing ``data-*`` attributes,
    every absolute ``http(s)`` URL (scripts included), and quoted root-relative
    paths. Matches are ordered by position so document order is preserved across
    the several patterns; the caller resolves and scope-filters each value.
    """
    found: list[tuple[int, str]] = []
    for pattern in (_ATTR_LINK, _FRAME_SRC, _DATA_ATTR, _ROOT_REL):
        for m in pattern.finditer(html):
            found.append((m.start(1), m.group(1)))
    for m in _ABS_URL.finditer(html):
        found.append((m.start(), m.group(0).rstrip(_URL_TRAILING)))
    found.sort(key=lambda pair: pair[0])
    return _clean([value for _, value in found])


def extract_script_srcs(html: str) -> list[str]:
    """``<script src>`` values, in document order, de-duplicated."""
    return _clean(_SCRIPT_SRC.findall(html))
