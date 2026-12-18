"""Detection surfaces: every place a response can hand the browser a new URL.

An open redirect is only exploitable through a surface a browser acts on. The
engine must therefore read *all* of them, not just the ``Location`` header, and
record *which* surface carried the target so a finding can say how the redirect
happens (a `Location` 302 and a `javascript:` sink are very different bugs).

Parsing works on a transport-neutral :class:`ProbeResponse` rather than an
``httpx.Response``: the payloads under test produce malformed ``Location``
values (encoded-slash, backslash, ``javascript:``) that httpx's URL parser
refuses to even represent, so the probe layer captures raw header bytes and
hands them here. The HTML/JS extractors are deliberately best-effort regex
heuristics -- documented as such -- because a real page's client-side
navigation cannot be resolved without executing it (that is what the L3
Playwright rung is for).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class Surface(StrEnum):
    """How a response conveys a redirect target."""

    LOCATION = "location_header"
    REFRESH = "refresh_header"
    META_REFRESH = "meta_refresh"
    JS = "js_sink"
    DOM = "dom_sink"


@dataclass(frozen=True)
class DetectedTarget:
    """A raw target string and the surface it was found on.

    ``target`` is kept exactly as the server emitted it -- unquoted and
    un-decoded -- so the browser-truth resolver sees what a browser would.
    """

    target: str
    surface: Surface


@dataclass(frozen=True)
class ProbeResponse:
    """A transport-neutral view of one HTTP response.

    ``headers`` must be keyed by lower-cased header name. ``text`` is the body
    decoded as text (empty for header-only responses).
    """

    status_code: int
    headers: Mapping[str, str]
    text: str = ""
    #: Actual request headers after the transport applied its cookie jar/defaults.
    request_headers: Mapping[str, str] = field(default_factory=dict)


def _target_after_url(value: str) -> str | None:
    """Extract the target from a ``...;url=<target>`` refresh directive."""
    match = re.search(r"url\s*=\s*(.+)$", value, re.IGNORECASE | re.DOTALL)
    if match is None:
        return None
    return match.group(1).strip().strip("'\"")


# A <meta http-equiv="refresh" content="0; url=...">, tolerant of attribute
# order, quote style and whitespace.
_META_REFRESH = re.compile(
    r"<meta[^>]*?http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*?"
    r"content\s*=\s*['\"][^'\"]*?url\s*=\s*([^'\"]+)['\"]",
    re.IGNORECASE | re.DOTALL,
)

# Best-effort client-side navigation sinks. These cannot prove a redirect on
# their own (no JS is executed here); they flag a candidate for the L3 browser
# rung to confirm. All the window-proxy forms (``window``/``self``/``top``/
# ``parent``/``document``) point at the same navigable ``location``, so each
# assignment/call surface accepts any of them -- a redirect written
# ``document.location = "…"`` or ``self.location.href = "…"`` is as real as the
# bare ``location.href`` form. A URL *literal* is required (a value read from a
# DOM source has none and is handled by :func:`extract_dom_sinks` instead).
_NAV_PROXY = r"(?:window|self|top|parent|document)\s*\.\s*location"
_JS_SINKS = (
    re.compile(r"location\s*\.\s*href\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(_NAV_PROXY + r"(?:\s*\.\s*href)?\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(
        r"(?:" + _NAV_PROXY + r"|location)\s*\.\s*assign\(\s*['\"]([^'\"]+)['\"]\s*\)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:" + _NAV_PROXY + r"|location)\s*\.\s*replace\(\s*['\"]([^'\"]+)['\"]\s*\)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:window|self|top|parent)\s*\.\s*open\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
)


# DOM-based redirect gadgets: a navigation sink whose value is read at runtime
# from an attacker-influenceable DOM source, with no URL literal to extract.
# These are pure browser-engine behaviour -- the server response is identical
# whatever the attacker puts in `location.hash`, so they are invisible to a
# header/chain scan and can only be confirmed by the L3 browser rung. The
# detector flags the gadget (reporting the source expression as the "target")
# so a page carrying one is surfaced as a browser-required candidate, honestly
# distinct from a confirmed redirect.
_DOM_SOURCE = (
    r"(?:location\s*\.\s*(?:hash|search|href|pathname|toString\(\))"
    r"|document\s*\.\s*(?:URL|documentURI|referrer|baseURI)"
    r"|window\s*\.\s*name)"
)
_DOM_SINKS = (
    re.compile(
        r"(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*([^;\n{}]*"
        + _DOM_SOURCE
        + r"[^;\n]*)",
        re.IGNORECASE,
    ),
    re.compile(
        r"location\s*\.\s*(?:assign|replace)\(\s*([^)]*" + _DOM_SOURCE + r"[^)]*)\)",
        re.IGNORECASE,
    ),
    re.compile(
        r"window\s*\.\s*open\(\s*([^),]*" + _DOM_SOURCE + r"[^),]*)",
        re.IGNORECASE,
    ),
)


def extract_dom_sinks(response: ProbeResponse) -> list[DetectedTarget]:
    """Return DOM-based redirect gadgets found in the response body.

    Each :class:`DetectedTarget` carries the *source expression* (e.g.
    ``location.hash.slice(1)``) as its ``target`` and :attr:`Surface.DOM`. These
    are heuristic, browser-required candidates: no URL is resolvable statically,
    so they are never confirmed without the L3 rung. Kept separate from
    :func:`extract_targets` so the ladder's L0/L1 logic is unchanged.
    """
    found: list[DetectedTarget] = []
    seen: set[str] = set()
    if not response.text:
        return found
    for pattern in _DOM_SINKS:
        for match in pattern.finditer(response.text):
            expr = match.group(1).strip()
            if expr and expr not in seen:
                seen.add(expr)
                found.append(DetectedTarget(expr, Surface.DOM))
    return found


def extract_targets(response: ProbeResponse) -> list[DetectedTarget]:
    """Return every redirect target the response offers, with its surface.

    Order is stable: header surfaces first (Location, then Refresh), then the
    HTML meta-refresh, then JS sinks in document order. Duplicates on the same
    surface are collapsed; the same target on two different surfaces is kept
    twice, because the surface is part of the finding.
    """
    found: list[DetectedTarget] = []
    seen: set[tuple[str, Surface]] = set()

    def add(target: str, surface: Surface) -> None:
        target = target.strip()
        if not target:
            return
        key = (target, surface)
        if key in seen:
            return
        seen.add(key)
        found.append(DetectedTarget(target, surface))

    if response.status_code in _REDIRECT_STATUSES:
        location = response.headers.get("location")
        if location:
            add(location, Surface.LOCATION)

    refresh = response.headers.get("refresh")
    if refresh:
        target = _target_after_url(refresh)
        if target:
            add(target, Surface.REFRESH)

    if response.text:
        for match in _META_REFRESH.finditer(response.text):
            add(match.group(1), Surface.META_REFRESH)
        for pattern in _JS_SINKS:
            for match in pattern.finditer(response.text):
                add(match.group(1), Surface.JS)

    return found
