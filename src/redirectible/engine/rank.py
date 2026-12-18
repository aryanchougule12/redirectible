"""Ranking engine.

Turn a candidate list into an ordered, deduplicated probe queue by scoring each
candidate with the Step 1 differential engine and sorting so the
highest-probability bypasses are tried first.

Primary key is the disagreement score (how many real validators would permit a
value the browser sends off-site). Ties prefer host-crossing payloads over
dangerous-scheme ones, then shorter payloads (more likely to survive proxies),
then the payload string itself for a fully deterministic order.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..differential.origin import TrustedBase
from ..differential.panel import DifferentialResult, evaluate
from ..mutators.grammar import MutationContext, generate


@dataclass(frozen=True)
class RankedPayload:
    """One candidate with its differential verdict and score."""

    payload: str
    result: DifferentialResult
    score: int


def _sort_key(item: RankedPayload) -> tuple[int, int, int, str]:
    dangerous_rank = 1 if item.result.is_dangerous_scheme else 0
    return (-item.score, dangerous_rank, len(item.payload), item.payload)


def _keep(result: DifferentialResult, include_unscored: bool) -> bool:
    # Dangerous schemes are always worth probing (escalation targets).
    if result.is_dangerous_scheme:
        return True
    if not result.crosses_site:
        # Same-site controls are never a redirect bypass.
        return False
    if result.disagreement_score > 0:
        return True
    # Cross-site but no validator fooled: noise unless explicitly requested.
    return include_unscored


def rank(
    candidates: list[str],
    trusted_base: TrustedBase,
    include_unscored: bool = False,
) -> list[RankedPayload]:
    """Score and order *candidates*, dropping noise unless *include_unscored*."""
    kept: list[RankedPayload] = []
    for candidate in candidates:
        result = evaluate(candidate, trusted_base)
        if _keep(result, include_unscored):
            kept.append(RankedPayload(candidate, result, result.disagreement_score))
    kept.sort(key=_sort_key)
    return kept


def generate_ranked(
    trusted_base: TrustedBase,
    canary_host: str,
    max_candidates: int = 500,
    include_unscored: bool = False,
    depth: int = 2,
    enabled: list[str] | None = None,
) -> list[RankedPayload]:
    """Single entry point the probe engine (Step 4) will call.

    Generates candidates for *trusted_base* injecting *canary_host*, then ranks
    them into a probe queue.
    """
    if trusted_base.host is None:
        raise ValueError("trusted base must have a host")
    ctx = MutationContext(
        trusted_host=trusted_base.host,
        canary_host=canary_host,
        trusted_scheme=trusted_base.scheme,
    )
    candidates = generate(ctx, enabled=enabled, depth=depth, max_candidates=max_candidates)
    return rank(candidates, trusted_base, include_unscored=include_unscored)



def generate_ranked_from_packs(
    trusted_base: TrustedBase,
    canary_host: str,
    pack_ids: list[str],
    max_candidates: int = 500,
    include_unscored: bool = False,
    depth: int = 2,
) -> list[RankedPayload]:
    """Generate and differential-rank values from explicitly selected packs.

    This is a local generation/ranking API only. It performs no network I/O;
    callers must still use the scanner's scope, authorization, rate and
    verification gates before any live request.
    """
    if trusted_base.host is None:
        raise ValueError("trusted base must have a host")
    from ..mutators.packs import generate_from_packs

    ctx = MutationContext(
        trusted_host=trusted_base.host,
        canary_host=canary_host,
        trusted_scheme=trusted_base.scheme,
    )
    candidates = generate_from_packs(
        ctx, pack_ids, depth=depth, max_candidates=max_candidates
    )
    return rank(candidates, trusted_base, include_unscored=include_unscored)
