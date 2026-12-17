"""The comparator: fold the browser-truth resolver and the validator panel
into a single, rankable verdict for one candidate.

A high ``disagreement_score`` means many real validators would permit a value
that the browser actually sends off-site — a near-certain exploitable payload.
Step 2's ranking consumes this score to decide send order.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .browser import resolve_origin
from .origin import Origin, TrustedBase
from .validators import PANEL, Validator


@dataclass(frozen=True)
class DifferentialResult:
    """The computed disagreement between validators and the browser."""

    candidate: str
    browser_origin: Origin | None
    fooled_validators: list[str] = field(default_factory=list)
    disagreement_score: int = 0
    crosses_site: bool = False
    is_dangerous_scheme: bool = False


def evaluate(
    candidate: str,
    trusted_base: TrustedBase,
    panel: tuple[Validator, ...] = PANEL,
) -> DifferentialResult:
    """Score how far the validators disagree with the browser for *candidate*.

    A validator is "fooled" when the browser leaves the trusted site (a
    cross-site navigation or a dangerous scheme) yet that validator would still
    allow the candidate.
    """
    if trusted_base.host is None:
        raise ValueError("trusted base must have a host")
    trusted_host = trusted_base.host
    trusted_scheme = trusted_base.scheme

    browser_origin = resolve_origin(candidate, trusted_base.url)

    is_dangerous = browser_origin is not None and browser_origin.is_dangerous_scheme
    leaves_site = False
    if browser_origin is not None and browser_origin.host is not None:
        leaves_site = not browser_origin.same_site(trusted_base)
    crosses_site = leaves_site or is_dangerous

    fooled: list[str] = []
    if crosses_site:
        fooled = [
            v.name
            for v in panel
            if v.allows(candidate, trusted_host, trusted_scheme)
        ]

    return DifferentialResult(
        candidate=candidate,
        browser_origin=browser_origin,
        fooled_validators=fooled,
        disagreement_score=len(fooled),
        crosses_site=crosses_site,
        is_dangerous_scheme=is_dangerous,
    )
