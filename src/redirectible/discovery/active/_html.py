"""Tiny, dependency-free extractors for links and script srcs in HTML.

Regex-based on purpose: the crawler needs candidate URLs to enqueue (in scope)
or surface (off scope), not a full DOM. Values are returned raw (still relative,
still percent-encoded); the caller resolves and scope-filters, so the scope gate
is the safety net for anything speculative this pulls out.

**Exhaustive on purpose.** Real pages reference URLs in many shapes, and the
dashboard's two-column view wants *every* one: in-scope URLs to crawl and every
off-scope URL to list (trackers, CDNs, third-party widgets). So beyond the
classic ``href``/``action`` this reads ``src`` (any element), ``srcset`` (each
candidate, descriptors dropped), ``poster``, URL-bearing ``data-*`` attributes,
``<meta http-equiv=refresh ... url=...>``, CSS ``url(...)`` in ``style=`` and
inline ``<style>``, and absolute / protocol-relative (``//host/…``) /
root-relative (``/path``) URLs inside inline ``<script>`` and JSON/text. The
downstream scope filter decides which are crawled and which are only surfaced.
"""

from __future__ import annotations

import re

# href="..." / action="..." / poster="..." (quoted), any element.
_ATTR_LINK = re.compile(
    r"(?:href|action|poster)\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE
)
# src="..." on any element (iframe/frame/img/script/audio/video/source/track/…).
_ANY_SRC = re.compile(r"\ssrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# srcset="a.jpg 1x, b.jpg 2x": a comma list of "url [descriptor]" candidates.
_SRCSET = re.compile(r"\ssrcset\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# Any data-* attribute value (filtered to URL-shaped values below), used by JS nav.
_DATA_ATTR = re.compile(r"\bdata-[a-z0-9-]+\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
# <meta http-equiv="refresh" content="3; url=...">: the redirect target.
_META_REFRESH = re.compile(
    r"<meta[^>]*?http-equiv\s*=\s*['\"]refresh['\"][^>]*?"
    r"content\s*=\s*['\"][^'\"]*?url\s*=\s*([^'\"]+)['\"]",
    re.IGNORECASE,
)
# CSS url(...) in style="" and inline <style>, quoted or bare.
_CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")]+?)['\"]?\s*\)", re.IGNORECASE)
# Any absolute http(s) URL anywhere (including inside inline <script>/JSON).
_ABS_URL = re.compile(r"https?://[^\s'\"<>()]+", re.IGNORECASE)
# Quoted protocol-relative URL ("//host/path"): common in script/JSON. Quoted
# only, so a "// comment" in script is never mistaken for one.
_PROTO_REL = re.compile(r"['\"](//[A-Za-z0-9.-]+/[^'\"\s<>]*)['\"]")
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


def _is_url_shaped(value: str) -> bool:
    """True for a ``data-*`` value worth treating as a URL.

    Keeps absolute (``http(s)://``), protocol-relative (``//host``) and
    root-relative (``/path``) values; drops plain data like ``data-count="5"``.
    """
    v = value.strip()
    return v.startswith(("/", "http://", "https://")) or "://" in v


def extract_links(html: str) -> list[str]:
    """Every candidate URL referenced in *html*, in document order, de-duplicated.

    Reads ``href``/``action``/``poster``, any ``src``, ``srcset`` candidates,
    URL-bearing ``data-*`` attributes, ``<meta refresh>`` targets, CSS
    ``url(...)``, every absolute ``http(s)`` URL (scripts included), and quoted
    protocol-relative and root-relative paths. Matches are ordered by position
    so document order is preserved across the several patterns; the caller
    resolves and scope-filters each value (in-scope ones are crawled, off-scope
    ones surfaced but never fetched).
    """
    found: list[tuple[int, str]] = []
    for pattern in (_ATTR_LINK, _ANY_SRC, _META_REFRESH, _CSS_URL, _PROTO_REL, _ROOT_REL):
        for m in pattern.finditer(html):
            found.append((m.start(1), m.group(1)))
    for m in _DATA_ATTR.finditer(html):
        if _is_url_shaped(m.group(1)):
            found.append((m.start(1), m.group(1)))
    for m in _SRCSET.finditer(html):
        # Each comma-separated candidate is "url [descriptor]"; take the url.
        for candidate in m.group(1).split(","):
            token = candidate.strip().split()
            if token:
                found.append((m.start(1), token[0]))
    for m in _ABS_URL.finditer(html):
        found.append((m.start(), m.group(0).rstrip(_URL_TRAILING)))
    found.sort(key=lambda pair: pair[0])
    return _clean([value for _, value in found])


def extract_script_srcs(html: str) -> list[str]:
    """``<script src>`` values, in document order, de-duplicated."""
    return _clean(_SCRIPT_SRC.findall(html))
