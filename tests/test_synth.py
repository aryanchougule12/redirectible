"""Active-fuzz candidate synthesis (CP1): discovery-layer behaviour only."""

from __future__ import annotations

from redirectible.discovery.filter import (
    Candidate,
    CandidatePriority,
    rank_candidates,
    url_template,
)
from redirectible.discovery.synth import (
    FuzzConfig,
    endpoint_synth_candidates,
    synthesize_candidates,
)


def test_disabled_by_default_yields_nothing() -> None:
    urls = ["https://x.test/go", "https://x.test/login"]
    assert synthesize_candidates(urls, FuzzConfig()) == []
    assert synthesize_candidates(urls, FuzzConfig(enabled=False)) == []


def test_each_endpoint_gets_paramless_plus_one_per_synth_param() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("next", "url"))
    got = synthesize_candidates(["https://x.test/go"], cfg)
    assert all(c.synthetic for c in got)
    params = sorted((c.param or "") for c in got)
    assert params == ["", "next", "url"]
    # param=None candidate unlocks path/header (needs_param=False) surfaces.
    assert any(c.param is None for c in got)


def test_template_dedup_collapses_near_duplicate_endpoints() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("next",))
    urls = [f"https://x.test/blog/{i}" for i in range(50)]
    got = synthesize_candidates(urls, cfg)
    # One endpoint template -> one paramless + one per synth param.
    assert len(got) == 2
    assert len({url_template(c.url) for c in got}) == 1


def test_skips_params_a_real_candidate_already_covers() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("next", "url"))
    real = [
        Candidate(
            url="https://x.test/go?next=/a",
            param="next",
            priority=CandidatePriority.WORDLIST,
        )
    ]
    got = synthesize_candidates(["https://x.test/go?next=/a"], cfg, real)
    synth_params = {c.param for c in got}
    # "next" is observed on this template -> not re-synthesized; "url" still is.
    assert "next" not in synth_params
    assert "url" in synth_params
    assert None in synth_params


def test_real_candidates_outrank_every_synthetic_after_merge() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("redirect_uri",))
    real = [
        Candidate(
            url="https://x.test/go?next=/a",
            param="next",
            priority=CandidatePriority.WORDLIST,  # lowest real priority
        )
    ]
    synth = synthesize_candidates(["https://x.test/login"], cfg)  # AUTH-priority synth
    merged = rank_candidates([*real, *synth])
    # Even an AUTH synthetic sorts below a WORDLIST real one.
    assert merged[0].synthetic is False
    assert all(c.synthetic for c in merged[1:])


def test_auth_flavoured_names_and_paths_rank_up_among_synthetics() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("redirect_uri", "next"))
    got = synthesize_candidates(["https://x.test/page"], cfg)
    by_param = {c.param: c for c in got}
    # redirect_uri is an auth-flavoured name -> AUTH; plain "next" -> WORDLIST.
    assert by_param["redirect_uri"].priority == CandidatePriority.AUTH
    assert by_param["next"].priority == CandidatePriority.WORDLIST


def test_auth_path_lifts_the_paramless_candidate() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=())
    on_auth = synthesize_candidates(["https://x.test/oauth/authorize"], cfg)
    on_plain = synthesize_candidates(["https://x.test/page"], cfg)
    assert on_auth[0].param is None
    assert on_auth[0].priority == CandidatePriority.AUTH
    assert on_plain[0].priority == CandidatePriority.WORDLIST


def test_max_endpoints_prefers_auth_paths_then_deterministic() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=(), max_endpoints=1)
    urls = ["https://x.test/aaa", "https://x.test/login"]
    got = synthesize_candidates(urls, cfg)
    # Only one endpoint synthesized, and it is the auth one.
    assert len(got) == 1
    assert "/login" in got[0].url


def test_max_synth_candidates_hard_caps_keeping_highest_priority() -> None:
    cfg = FuzzConfig(
        enabled=True,
        synth_params=("next", "url", "redirect"),
        max_synth_candidates=2,
    )
    got = synthesize_candidates(["https://x.test/oauth/authorize"], cfg)
    assert len(got) == 2
    # All survivors are AUTH (auth path), highest priority kept.
    assert all(c.priority == CandidatePriority.AUTH for c in got)


def test_synth_params_deduplicated_case_insensitively() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("next", "NEXT", "Next"))
    got = synthesize_candidates(["https://x.test/go"], cfg)
    named = [c.param for c in got if c.param is not None]
    assert named == ["next"]


def test_endpoint_helper_matches_single_endpoint_synthesis() -> None:
    cfg = FuzzConfig(enabled=True, synth_params=("next", "url"))
    helper = endpoint_synth_candidates("https://x.test/go", cfg)
    assert all(c.synthetic for c in helper)
    assert sorted((c.param or "") for c in helper) == ["", "next", "url"]
    # skip_params removes a covered name.
    skipped = endpoint_synth_candidates("https://x.test/go", cfg, skip_params=["NEXT"])
    assert "next" not in {c.param for c in skipped}


def test_dedup_key_separates_real_and_synthetic_same_param() -> None:
    from redirectible.discovery.filter import candidate_key

    real = candidate_key("https://x.test/go?next=/a", "next", False)
    synth = candidate_key("https://x.test/go", "next", True)
    assert real != synth
    assert real[2] is False
    assert synth[2] is True
