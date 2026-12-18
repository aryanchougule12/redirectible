"""Turn a pile of discovered URLs into a ranked, de-duplicated candidate set.

Three jobs:

1. **Keep only redirect candidates.** A URL survives if it carries a query
   parameter whose *name* is in the redirect wordlist, or whose *value* already
   looks like a URL or path (including percent-encoded forms).
2. **Prioritise auth/SSO.** Parameters like ``redirect_uri``/``RelayState`` and
   endpoints like ``/login`` or ``/oauth`` float to the top: an open redirect
   there is the token-theft case, so it is tested first.
3. **Template dedup.** URLs that differ only in parameter *values* or in numeric
   / UUID path segments collapse to one representative (``?next=1/2/3`` -> one,
   ``/u/1/redir`` and ``/u/2/redir`` -> one).

Output is an ordered list of :class:`Candidate` ``(url, param, priority)``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from ..engine.finding import AUTH_PARAMS
from .param_wordlist import (
    HIGH_PRIORITY_PARAMETER_FAMILIES,
    REDIRECT_PARAMS,
    parameter_family,
)

_WORDLIST = frozenset(name.lower() for name in REDIRECT_PARAMS)

# Path fragments that mark an auth/SSO flow (open redirect here -> token theft).
_AUTH_PATH_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/logon",
    "/oauth",
    "/oauth2",
    "/sso",
    "/saml",
    "/authorize",
    "/authorization",
    "/openid",
    "/connect",
    "/callback",
)

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEXISH = re.compile(r"^[0-9a-f]{12,}$", re.IGNORECASE)


class CandidatePriority(IntEnum):
    """Higher is tested first."""

    WORDLIST = 1  # a redirect-wordlist param, value not obviously a URL
    URL_SHAPED = 2  # the param value already looks like a URL/path
    AUTH = 3  # an auth/SSO param or endpoint (token-theft severity)

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Candidate:
    """One (url, param) worth scanning, with why it ranked where it did.

    ``param`` is ``None`` for a synthetic endpoint-only candidate: no observed
    parameter, just the path/header surfaces the scanner tries with
    ``needs_param=False``. ``synthetic`` marks a candidate the active-fuzz mode
    injected (a param the target was never observed to use); synthetic
    candidates always rank below every real one (see :func:`rank_candidates`).
    """

    url: str
    param: str | None
    priority: CandidatePriority
    synthetic: bool = False


def value_looks_redirecty(value: str) -> bool:
    """True if a parameter value already looks like a URL or path target.

    Covers plain and percent-encoded forms (``https://``, ``//``, ``/path``,
    ``%2f%2f``, ``https%3a//``).
    """
    v = value.strip()
    if not v:
        return False
    for candidate in (v, unquote(v)):
        low = candidate.lower()
        if low.startswith(("http://", "https://", "//", "/")) or "://" in low:
            return True
    return False


def _is_auth_path(path: str) -> bool:
    low = path.lower()
    return any(marker in low for marker in _AUTH_PATH_MARKERS)


def _normalize_segment(segment: str) -> str:
    if segment.isdigit() or _UUID.match(segment) or _HEXISH.match(segment):
        return "{id}"
    return segment


def _template(parts: SplitResult) -> str:
    """A value-blind, id-collapsed signature so near-duplicate URLs fold together."""
    path = "/".join(_normalize_segment(seg) for seg in parts.path.split("/"))
    names = sorted(name for name, _ in parse_qsl(parts.query, keep_blank_values=True))
    query = "&".join(f"{name}=*" for name in names)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def url_template(url: str) -> str:
    """Public: the value-blind, id-collapsed signature of *url* (the dedup key).

    Two URLs that differ only in parameter *values* or in numeric/UUID/hex path
    segments share one template, so this is what collapses near-duplicates.
    """
    return _template(urlsplit(url))


def candidate_key(
    url: str, param: str | None, synthetic: bool = False
) -> tuple[str, str, bool]:
    """The dedup identity of one candidate: ``(template, param, synthetic)``.

    The streaming pipeline keys its live dedup on exactly this, so a candidate is
    scanned once whether it reaches the filter from one source or several.
    ``synthetic`` is part of the key so a real ``?next=`` and a synthesized
    ``?next=`` on the same template never collide. ``param=None`` (the
    endpoint-only synthetic candidate) keys on an empty param.
    """
    return (url_template(url), (param or "").lower(), synthetic)


def qualifying_params(url: str) -> list[tuple[str, CandidatePriority]]:
    """The redirect-candidate params of one URL, each with its priority.

    One place decides what qualifies and how it ranks, so the batch filter and
    the streaming filter never drift: a param qualifies when its name is in the
    redirect wordlist or its value already looks like a URL/path, and auth/SSO
    params or endpoints outrank a plain url-shaped value, which outranks a bare
    wordlist hit.
    """
    parts = urlsplit(url)
    auth_path = _is_auth_path(parts.path)
    out: list[tuple[str, CandidatePriority]] = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        lower = name.lower()
        in_wordlist = lower in _WORDLIST
        url_shaped = value_looks_redirecty(value)
        if not (in_wordlist or url_shaped):
            continue
        family = parameter_family(name)
        if (
            lower in AUTH_PARAMS
            or auth_path
            or family in HIGH_PRIORITY_PARAMETER_FAMILIES
        ):
            priority = CandidatePriority.AUTH
        elif url_shaped:
            priority = CandidatePriority.URL_SHAPED
        else:
            priority = CandidatePriority.WORDLIST
        out.append((name, priority))
    return out


def rank_candidates(candidates: Iterable[Candidate]) -> list[Candidate]:
    """Order real before synthetic, then auth/SSO first, then URL and param.

    ``synthetic`` is the top sort key, so every real candidate ranks above every
    synthesized one however high the synthetic one's priority: active-fuzz
    injections are always tested after everything the target actually exposed.
    """
    return sorted(
        candidates,
        key=lambda c: (c.synthetic, -int(c.priority), c.url, c.param or ""),
    )


def select_candidates_with_stats(urls: Iterable[str]) -> tuple[list[Candidate], int]:
    """Like :func:`select_candidates`, but also report the pre-dedup pair count.

    The second value is how many ``(url, param)`` pairs qualified *before*
    template dedup, so callers can report a dedup ratio.
    """
    chosen: dict[tuple[str, str, bool], Candidate] = {}
    qualifying = 0
    for url in urls:
        for name, priority in qualifying_params(url):
            qualifying += 1
            key = candidate_key(url, name)
            if key not in chosen:
                chosen[key] = Candidate(url=url, param=name, priority=priority)
    return rank_candidates(chosen.values()), qualifying


def select_candidates(urls: Iterable[str]) -> list[Candidate]:
    """Filter to redirect candidates, dedup by template, rank auth/SSO first."""
    candidates, _ = select_candidates_with_stats(urls)
    return candidates
