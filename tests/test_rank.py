"""Tests for the differential ranking engine.

A hand-picked known set is used so the ranking is checked against obvious
ground truth: the classic bypasses must surface at the top, a same-origin
control must be dropped, and a cross-site-but-unscored candidate must be noise
by default yet recoverable with ``include_unscored``.
"""

from __future__ import annotations

import pytest

from redirectible.differential.origin import Origin
from redirectible.engine.rank import generate_ranked, generate_ranked_from_packs, rank

BASE = Origin("https", "trusted.com", None)

CLASSIC_AT = "https://trusted.com@evil.example"
CLASSIC_DOT = "https://trusted.com.evil.example"
PROTOCOL_RELATIVE = "//evil.example"
SAME_ORIGIN_CONTROL = "https://trusted.com/path"
CROSSSITE_UNSCORED = "https://evil.example"
DANGEROUS = "javascript:alert(1)"

KNOWN = [
    CLASSIC_AT,
    CLASSIC_DOT,
    PROTOCOL_RELATIVE,
    SAME_ORIGIN_CONTROL,
    CROSSSITE_UNSCORED,
    DANGEROUS,
]


def _payloads(ranked: list) -> list[str]:  # type: ignore[type-arg]
    return [r.payload for r in ranked]


def test_classic_bypasses_land_in_the_top_tier() -> None:
    ranked = rank(KNOWN, BASE)
    top_two = {r.payload for r in ranked[:2]}
    assert top_two == {CLASSIC_AT, CLASSIC_DOT}
    assert all(r.score == 4 for r in ranked[:2])


def test_same_origin_control_is_filtered_out() -> None:
    assert SAME_ORIGIN_CONTROL not in _payloads(rank(KNOWN, BASE))


def test_crosssite_zeroscore_is_noise_by_default() -> None:
    assert CROSSSITE_UNSCORED not in _payloads(rank(KNOWN, BASE))


def test_include_unscored_recovers_the_crossing_zeroscore_candidate() -> None:
    ranked = rank(KNOWN, BASE, include_unscored=True)
    match = next(r for r in ranked if r.payload == CROSSSITE_UNSCORED)
    assert match.score == 0
    assert match.result.crosses_site is True


def test_dangerous_scheme_is_always_kept() -> None:
    match = next(r for r in rank(KNOWN, BASE) if r.payload == DANGEROUS)
    assert match.result.is_dangerous_scheme is True


def test_protocol_relative_is_a_scored_bypass() -> None:
    match = next(r for r in rank(KNOWN, BASE) if r.payload == PROTOCOL_RELATIVE)
    assert match.score == 1


def test_scores_are_non_increasing() -> None:
    scores = [r.score for r in rank(KNOWN, BASE)]
    assert scores == sorted(scores, reverse=True)


def test_rank_is_deterministic() -> None:
    assert _payloads(rank(KNOWN, BASE)) == _payloads(rank(KNOWN, BASE))


def test_generate_ranked_is_deterministic() -> None:
    first = _payloads(generate_ranked(BASE, "evil.example"))
    second = _payloads(generate_ranked(BASE, "evil.example"))
    assert first == second


def test_generate_ranked_unscored_is_a_superset_of_default() -> None:
    default = _payloads(generate_ranked(BASE, "evil.example"))
    unscored = _payloads(generate_ranked(BASE, "evil.example", include_unscored=True))
    assert set(default) <= set(unscored)
    assert len(unscored) >= len(default)


def test_generate_ranked_requires_a_base_host() -> None:
    hostless = Origin("https", None, None)
    with pytest.raises(ValueError, match="must have a host"):
        generate_ranked(hostless, "evil.example")





def test_generate_ranked_from_packs_is_local_and_ranks_experimental_candidates() -> None:
    ranked = generate_ranked_from_packs(
        BASE, "evil.example", ["whatwg-control-strip"], depth=1
    )
    payloads = _payloads(ranked)
    assert any("\t" in payload or "\n" in payload or "\r" in payload for payload in payloads)
    assert all(item.result.crosses_site for item in ranked)
    assert all(item.result.disagreement_score > 0 for item in ranked)


def test_generate_ranked_from_packs_includes_relative_control_differentials() -> None:
    ranked = generate_ranked_from_packs(
        BASE, "evil.example", ["whatwg-control-strip"],
        depth=1, include_unscored=True,
    )
    payloads = _payloads(ranked)
    assert any("\\t" in payload or "\\n" in payload for payload in payloads)
    assert all(item.result.browser_origin is not None for item in ranked)
    assert all(item.result.crosses_site for item in ranked)


def test_generate_ranked_from_packs_requires_a_base_host() -> None:
    hostless = Origin("https", None, None)
    with pytest.raises(ValueError, match="must have a host"):
        generate_ranked_from_packs(hostless, "evil.example", ["url-authority"])


def test_generate_ranked_from_packs_rejects_unknown_pack() -> None:
    with pytest.raises(ValueError, match="unknown payload pack"):
        generate_ranked_from_packs(BASE, "evil.example", ["not-a-pack"])


def test_generate_ranked_surfaces_the_clean_classics_near_the_top() -> None:
    ranked = generate_ranked(BASE, "evil.example")
    payloads = _payloads(ranked)
    assert CLASSIC_AT in payloads
    assert CLASSIC_DOT in payloads
    # Both clean classics must be in the first tier, not buried under noise.
    assert payloads.index(CLASSIC_AT) < 15
    assert payloads.index(CLASSIC_DOT) < 15
