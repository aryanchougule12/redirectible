"""HTML and inline-data URL extraction for active discovery.

HTML is parsed with the standard-library HTMLParser rather than applying
attribute regexes to the whole document. Navigation candidates and resource
references are kept separate so images, stylesheets and scripts do not consume
the page-crawl budget. extract_links() remains the compatibility union.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from html.parser import HTMLParser

# CSS url(...) references, quoted or unquoted.
_CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")]+?)['\"]?\s*\)", re.IGNORECASE)
# URL-shaped string literals in inline script / JSON data.
_INLINE_URL = re.compile(
    r"""['"\x60](https?://[^'"\x60\s<>]+|//[^'"\x60\s<>]+|/[A-Za-z0-9_][^'"\x60\s<>]*)['"\x60]""",
    re.IGNORECASE,
)
# A meta refresh content value may contain a quoted or unquoted URL.
_META_REFRESH_URL = re.compile(r"url\s*=\s*(.*?)\s*$", re.IGNORECASE)
_ABSOLUTE_TEXT_URL = re.compile(r"https?://[^\s'\"<>()]+", re.IGNORECASE)
_URL_TRAILING = ".,;:!?"


def _clean(values: Iterator[str] | list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        candidate = value.strip()
        if not candidate:
            continue
        lowered = candidate.lower()
        if lowered.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "vbscript:")):
            continue
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)
    return out


def _url_shaped(value: str) -> bool:
    candidate = value.strip().lower()
    return candidate.startswith(("/", "http://", "https://")) or "://" in candidate


def _srcset_urls(value: str) -> list[str]:
    """Return URL tokens from a srcset attribute, dropping width/density hints."""
    out: list[str] = []
    for item in value.split(","):
        fields = item.strip().split()
        if fields:
            out.append(fields[0])
    return out


def _css_urls(value: str) -> list[str]:
    return [match.group(1).strip() for match in _CSS_URL.finditer(value)]


def extract_inline_urls(text: str, max_urls: int = 1000) -> list[str]:
    """Extract a bounded set of URL-shaped quoted literals from inline JS/JSON."""
    found: list[str] = []
    for match in _INLINE_URL.finditer(text):
        found.append(match.group(1))
        if len(found) >= max_urls:
            break
    return _clean(found)


def extract_json_links(text: str, max_links: int = 1000) -> list[str]:
    """Extract URL-shaped JSON strings, bounded to avoid untrusted fan-out."""
    try:
        document: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []

    found: list[str] = []
    visited_nodes = 0
    max_nodes = max_links * 20

    def visit(value: object) -> None:
        nonlocal visited_nodes
        visited_nodes += 1
        if len(found) >= max_links or visited_nodes > max_nodes:
            return
        if isinstance(value, str):
            if _url_shaped(value):
                found.append(value)
        elif isinstance(value, dict):
            for child in value.values():
                if len(found) >= max_links:
                    break
                visit(child)
        elif isinstance(value, list):
            for child in value:
                if len(found) >= max_links:
                    break
                visit(child)

    try:
        visit(document)
    except RecursionError:
        return _clean(found)
    return _clean(found)


class _HTMLReferences(HTMLParser):
    """Collect navigational links and resource references in document order."""

    def __init__(self, max_links: int = 5000) -> None:
        super().__init__(convert_charrefs=True)
        self.max_links = max_links
        self.navigation: list[str] = []
        self.navigation_types: list[str] = []
        self.resources: list[str] = []
        self.resource_types: list[str] = []
        self.all: list[str] = []
        self.script_srcs: list[str] = []
        self._inline_kind: str | None = None
        self._inline_chunks: list[str] = []

    def _add(
        self,
        value: str | None,
        *,
        navigation: bool = False,
        resource: bool = False,
        reference_type: str = "navigation",
    ) -> None:
        if not value:
            return
        if navigation and len(self.navigation) >= self.max_links:
            return
        if resource and len(self.resources) >= self.max_links:
            return
        if len(self.all) >= self.max_links * 2:
            return
        candidate = value.strip()
        if not candidate:
            return
        self.all.append(candidate)
        if navigation:
            self.navigation.append(candidate)
            self.navigation_types.append(reference_type)
        if resource:
            self.resources.append(candidate)
            self.resource_types.append(reference_type)

    def _flush_inline(self) -> None:
        if not self._inline_kind:
            return
        body = "".join(self._inline_chunks)
        if self._inline_kind == "script":
            for value in extract_inline_urls(body, max_urls=self.max_links):
                self._add(value, navigation=True, reference_type="inline_script")
        elif self._inline_kind == "style":
            for value in _css_urls(body):
                self._add(value, resource=True, reference_type="inline_style_url")
        self._inline_kind = None
        self._inline_chunks = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value for name, value in attrs if name}
        tag = tag.lower()
        href = values.get("href")
        action = values.get("action")
        src = values.get("src")

        if tag in {"a", "area"}:
            self._add(href, navigation=True, reference_type="anchor")
        elif tag == "form":
            self._add(action, navigation=True, reference_type="form_action")
        elif tag in {"iframe", "frame"}:
            self._add(src, navigation=True, reference_type="frame")
        elif tag == "link" and href:
            rel = set((values.get("rel") or "").lower().split())
            if rel.intersection({"next", "prev"}):
                self._add(href, navigation=True, reference_type="pagination_link")
            elif rel.intersection({"stylesheet", "preload", "prefetch", "icon", "manifest"}):
                self._add(href, resource=True, reference_type="link_resource")

        # External scripts are resources, not HTML pages. JS mining consumes them.
        if tag == "script":
            self._add(src, resource=True, reference_type="script_src")
            if src:
                if len(self.script_srcs) < self.max_links:
                    self.script_srcs.append(src.strip())
            else:
                self._inline_kind = "script"
                self._inline_chunks = []

        # Static media and stylesheet references must not enter the page BFS.
        if tag in {"img", "source", "video", "audio", "track", "embed", "object"}:
            self._add(
                src,
                resource=True,
                reference_type="image_src" if tag == "img" else "media_src",
            )
        if tag in {"video", "img"}:
            self._add(values.get("poster"), resource=True, reference_type="poster")
        srcset = values.get("srcset")
        if srcset:
            for value in _srcset_urls(srcset):
                self._add(value, resource=True, reference_type="srcset")

        # Inline event handlers often contain a literal JavaScript navigation.
        for attr_name, attr_value in attrs:
            if attr_name.lower().startswith("on") and attr_value:
                for literal in extract_inline_urls(attr_value, max_urls=self.max_links):
                    self._add(literal, navigation=True, reference_type="event_handler")

        # Common application-specific navigation hints.
        for name in ("data-href", "data-url", "data-link", "data-redirect", "data-target"):
            attribute_value = values.get(name)
            if attribute_value and _url_shaped(attribute_value):
                self._add(attribute_value, navigation=True, reference_type=name)

        if tag == "meta" and (values.get("http-equiv") or "").strip().lower() == "refresh":
            match = _META_REFRESH_URL.search(values.get("content") or "")
            if match:
                self._add(
                    match.group(1).strip().strip("'\""),
                    navigation=True,
                    reference_type="meta_refresh",
                )

        # Inline style attributes are resource references, not crawl pages.
        style = values.get("style")
        if style:
            for value in _css_urls(style):
                self._add(value, resource=True, reference_type="inline_style_attribute")

        if tag == "style":
            self._inline_kind = "style"
            self._inline_chunks = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._inline_kind is not None:
            self._inline_chunks.append(data)
        else:
            # Preserve the legacy ability to notice absolute URLs in visible text.
            for match in _ABSOLUTE_TEXT_URL.finditer(data):
                value = match.group(0).rstrip(_URL_TRAILING)
                self._add(value, navigation=True, reference_type="absolute_text_url")

    def handle_endtag(self, tag: str) -> None:
        if self._inline_kind == tag.lower():
            self._flush_inline()


def _parse(html: str, max_links: int = 5000) -> _HTMLReferences:
    parser = _HTMLReferences(max_links=max_links)
    parser.feed(html)
    parser.close()
    parser._flush_inline()
    return parser


def extract_navigation_links(html: str, max_links: int = 1000) -> list[str]:
    """Return only links appropriate for page navigation / BFS crawling."""
    return _clean(_parse(html, max_links=max_links).navigation)


def extract_resource_links(html: str, max_links: int = 5000) -> list[str]:
    """Return static resources such as scripts, images, stylesheets and media."""
    return _clean(_parse(html, max_links=max_links).resources)


def _reference_pairs(
    urls: list[str], kinds: list[str]
) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for url, kind in zip(urls, kinds, strict=True):
        candidate = url.strip()
        if not candidate or candidate in seen:
            continue
        lowered = candidate.lower()
        if lowered.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "vbscript:")):
            continue
        seen.add(candidate)
        found.append((candidate, kind))
    return found


def extract_navigation_references(
    html: str, max_links: int = 1000
) -> list[tuple[str, str]]:
    """Return bounded navigation URLs paired with their extraction mechanism."""
    parser = _parse(html, max_links=max_links)
    return _reference_pairs(parser.navigation, parser.navigation_types)


def extract_resource_references(
    html: str, max_links: int = 5000
) -> list[tuple[str, str]]:
    """Return bounded static-resource URLs paired with their extraction mechanism."""
    parser = _parse(html, max_links=max_links)
    return _reference_pairs(parser.resources, parser.resource_types)


def extract_links(html: str, max_links: int = 5000) -> list[str]:
    """Return navigation and resource URL references (bounded per category)."""
    return _clean(_parse(html, max_links=max_links).all)


def extract_script_srcs(html: str, max_links: int = 1000) -> list[str]:
    """Return external script src values in document order, de-duplicated."""
    return _clean(_parse(html, max_links=max_links).script_srcs)
