"""Chain resolution: follow a redirect hop by hop, browser-truth at each step.

A single probe rarely tells the whole story: an app may bounce through two
in-app hops before the off-site jump, or gate the redirect behind a login hop.
``resolve_chain`` fetches the start URL, reads the target from every surface
(Part A), resolves it against the *current* URL with the Step 1 browser-truth
resolver, and -- for same-authority, browser-automatic hops -- follows it. It
stops at the first off-site/dangerous origin, a loop, a dead end, or the hop
limit. The verdict is the final resolved origin.

Only header- and meta-driven hops are followed, because a browser follows those
on its own. A JS sink cannot be followed without executing script, so it ends
the chain as a candidate for the L3 browser rung rather than a resolved hop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urljoin

from ..detect import Surface, extract_targets
from ..differential.browser import resolve_origin
from ..differential.origin import Origin
from .inject import QUERY, Injection, ProbeRequest
from .probe import Fetcher

#: Surfaces a browser acts on without running page script.
_AUTO_FOLLOW = frozenset({Surface.LOCATION, Surface.REFRESH, Surface.META_REFRESH})


class StopReason(StrEnum):
    """Why chain resolution ended."""

    OFF_SITE = "off_site"
    DANGEROUS_SCHEME = "dangerous_scheme"
    NO_REDIRECT = "no_redirect"
    UNRESOLVABLE = "unresolvable"
    JS_NOT_FOLLOWED = "js_not_followed"
    LOOP = "loop"
    MAX_HOPS = "max_hops"


@dataclass(frozen=True)
class Hop:
    """One step of a redirect chain."""

    url: str
    status: int
    surface: Surface | None
    target: str | None
    resolved_origin: Origin | None


@dataclass
class ChainResult:
    """The outcome of following a redirect chain."""

    start_url: str
    hops: list[Hop] = field(default_factory=list)
    final_origin: Origin | None = None
    stop_reason: StopReason = StopReason.NO_REDIRECT

    @property
    def redirect_count(self) -> int:
        """Number of redirect hops taken (internal + the final jump)."""
        return len(self.hops)


def _authority(origin: Origin | None) -> tuple[str | None, int | None] | None:
    if origin is None or origin.host is None:
        return None
    return (origin.host, origin.effective_port)


async def resolve_chain(
    fetcher: Fetcher,
    start_url: str,
    param: str | None = None,
    payload: str | None = None,
    max_hops: int = 10,
    headers: dict[str, str] | None = None,
    injection: Injection = QUERY,
) -> ChainResult:
    """Follow the redirect chain from *start_url* and return the final origin.

    If *payload* is given it is placed into the first hop by *injection* (the
    injection point); otherwise *start_url* is fetched as-is. Only the first hop
    carries the injection -- subsequent, browser-automatic hops are plain GETs,
    exactly as a browser would follow a ``Location``.
    """
    if payload is not None:
        first = injection.place(start_url, param, payload)
    else:
        first = ProbeRequest(url=start_url)
    first_url = first.url

    result = ChainResult(start_url=first_url)
    start_origin = resolve_origin(first_url, first_url)
    start_auth = _authority(start_origin)

    current = first_url
    visited = {current}
    for hop in range(max_hops):
        if hop == 0:
            merged = {**(headers or {}), **first.headers} or None
            response = await fetcher.fetch(
                current, merged, method=first.method, body=first.body
            )
        else:
            response = await fetcher.fetch(current, headers)
        targets = extract_targets(response)
        if not targets:
            result.stop_reason = StopReason.NO_REDIRECT
            return result

        primary = targets[0]
        origin = resolve_origin(primary.target, current)
        result.hops.append(
            Hop(current, response.status_code, primary.surface, primary.target, origin)
        )

        if origin is None:
            result.stop_reason = StopReason.UNRESOLVABLE
            return result

        if primary.surface not in _AUTO_FOLLOW:
            # A JS sink we cannot execute without a real browser: record the
            # resolved origin as evidence (L1), but do not claim we followed it
            # (L2). The L3 Playwright rung is what confirms script-driven navs.
            result.final_origin = origin
            result.stop_reason = StopReason.JS_NOT_FOLLOWED
            return result

        if origin.is_dangerous_scheme:
            result.final_origin = origin
            result.stop_reason = StopReason.DANGEROUS_SCHEME
            return result

        target_auth = _authority(origin)
        if target_auth != start_auth:
            # Left the starting app via a browser-automatic hop: verdict.
            result.final_origin = origin
            result.stop_reason = StopReason.OFF_SITE
            return result

        next_url = urljoin(current, primary.target)
        if next_url in visited:
            result.final_origin = origin
            result.stop_reason = StopReason.LOOP
            return result
        visited.add(next_url)
        current = next_url

    result.stop_reason = StopReason.MAX_HOPS
    return result
