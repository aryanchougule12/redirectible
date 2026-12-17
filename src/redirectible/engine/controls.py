"""False-positive controls, run before any hit is trusted.

A scanner that only sends attack payloads cannot tell a real bug from an
endpoint that simply always redirects, or from its own misfire. Three controls
guard against that:

* **Baseline** -- send benign in-scope values. If the endpoint redirects
  off-site (or anywhere) to a *fixed* destination regardless of input, the
  param is not input-controlled and any later "hit" is that fixed redirect, not
  a bypass -- suppress it (this is the ``catch_all_offsite`` case). If it never
  redirects, there is no sink to exploit.
* **Negative** -- send a value that is *not* a bypass (a benign same-site URL).
  If the detector still reports it reaching the canary, the detector is
  misfiring for this target and every hit here is suspect -- suppress and flag.
* **Double confirmation** (driven by the scanner) -- re-verify each L2+ hit with
  a second fresh nonce; a hit that does not reproduce is dropped.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..detect import extract_targets
from ..differential.browser import resolve_origin
from ..differential.origin import Origin
from .inject import HEADER_BENIGN_SHAPES, QUERY, Injection
from .probe import Fetcher
from .verify import Tier, verify

#: Benign, in-scope value *shapes* carrying a ``{m}`` marker, because different
#: validators accept different shapes and we are black-box. Each shape is sent
#: twice with distinct markers (:data:`_MARKERS`); if any accepted shape's
#: reflected target changes with the marker, the redirect is input-controlled.
_BENIGN_SHAPES = (
    "/{m}",  # relative (covers denylist-of-slashes validators)
    "https://trusted.com/{m}",  # bare allowed host
    "https://app.trusted.com/{m}",  # subdomain (covers hostname/suffix checks)
    "//trusted.com/{m}",  # protocol-relative
)

#: Two in-scope markers. A target that varies between them is input-driven; one
#: that stays constant regardless is a fixed redirect, not a usable sink.
_MARKERS = ("redirectible-baseline-aaa", "redirectible-baseline-bbb")

#: A lookalike that is *not* a real bypass: same-site, so it must never reach
#: the canary. If it does, the detector is wrong here.
_NEGATIVE = "https://trusted.com/redirectible-negative-control"


class BaselineVerdict(StrEnum):
    """What the baseline control concluded about an endpoint+param."""

    NO_SINK = "no_sink"
    FIXED = "fixed"  # redirects regardless of input -> not input-controlled
    INPUT_CONTROLLED = "input_controlled"


@dataclass(frozen=True)
class BaselineResult:
    verdict: BaselineVerdict
    detail: str = ""

    @property
    def suppresses(self) -> bool:
        """A FIXED or NO_SINK endpoint cannot carry an input-driven redirect."""
        return self.verdict in (BaselineVerdict.NO_SINK, BaselineVerdict.FIXED)


def _merge_headers(
    base: dict[str, str] | None, extra: dict[str, str]
) -> dict[str, str] | None:
    if not base and not extra:
        return None
    return {**(base or {}), **extra}


async def _primary_target(
    fetcher: Fetcher,
    entry: str,
    param: str | None,
    value: str,
    headers: dict[str, str] | None,
    injection: Injection,
) -> str | None:
    req = injection.place(entry, param, value)
    resp = await fetcher.fetch(
        req.url, _merge_headers(headers, req.headers), method=req.method, body=req.body
    )
    targets = extract_targets(resp)
    return targets[0].target if targets else None


async def baseline_control(
    fetcher: Fetcher,
    entry: str,
    param: str | None,
    headers: dict[str, str] | None = None,
    injection: Injection = QUERY,
) -> BaselineResult:
    """Classify whether the redirect is input-controlled, fixed, or absent.

    For each benign shape, probe both markers. A shape is *accepted* if either
    marker yields a target; it is *input-driven* if the two targets differ
    (including one present, one absent). Any input-driven shape -> the param
    controls the destination. Shapes accepted but constant regardless of marker
    -> a fixed redirect. Nothing accepted -> no sink.

    Header injections reflect a *host*, so they use host-varying benign shapes
    (the URL shapes vary only the path, which a header sink discards).
    """
    marker_a, marker_b = _MARKERS
    shapes = HEADER_BENIGN_SHAPES if injection.location == "header" else _BENIGN_SHAPES
    accepted_targets: list[str] = []
    for shape in shapes:
        ta = await _primary_target(
            fetcher, entry, param, shape.format(m=marker_a), headers, injection
        )
        tb = await _primary_target(
            fetcher, entry, param, shape.format(m=marker_b), headers, injection
        )
        if ta is None and tb is None:
            continue  # shape rejected
        if ta != tb:
            return BaselineResult(BaselineVerdict.INPUT_CONTROLLED)
        accepted_targets.append(ta if ta is not None else tb)  # type: ignore[arg-type]

    if not accepted_targets:
        return BaselineResult(BaselineVerdict.NO_SINK)
    # Some shape(s) accepted but each ignores the marker: fixed redirect.
    origin: Origin | None = resolve_origin(accepted_targets[0], entry)
    where = origin.host if origin and origin.host else "internal"
    return BaselineResult(BaselineVerdict.FIXED, f"fixed redirect to {where}")


async def negative_control(
    fetcher: Fetcher,
    entry: str,
    param: str | None,
    canary_host: str,
    headers: dict[str, str] | None = None,
    injection: Injection = QUERY,
) -> bool:
    """Return True if the detector *misfires*: a non-bypass reaches the canary."""
    result = await verify(
        fetcher, entry, param, _NEGATIVE, canary_host, headers=headers, injection=injection
    )
    return result.reached[Tier.L1_HEADER] or result.reached[Tier.L2_CHAIN]
