"""Benchmark harness tests.

These make the headline numbers themselves tested claims: the harness runs
deterministically, recall meets the published threshold, there are zero false
positives (and zero findings of any kind on safe endpoints), and results.json
carries the schema the README and CI depend on.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from redirectible.benchmark import (
    BenchmarkResult,
    FuzzBenchmarkResult,
    result_to_dict,
    result_to_markdown,
    run_benchmark,
    run_fuzz_benchmark,
    write_results,
)
from redirectible.lab.manifest import FUZZ_MANIFEST, MANIFEST

#: The published recall baseline (also the CI regression threshold). All
#: validator idioms, the five sink mechanisms, the five Part 2 injection
#: surfaces (path, POST body, reflected header, HPP, array), the two Part 3
#: payload families (IPv4-literal, Unicode-normalization), the Part 4 OAuth
#: authorize endpoint and the Part 5 path-relative backslash confirm at L2+;
#: only the two client-side JS sinks need a real browser (L3) and are not
#: confirmed here. Raised from 0.875 (14/16) -> 0.9 (19/21, injection surfaces)
#: -> 0.91 (21/23, payload families) -> 0.9167 (22/24, OAuth impact) ->
#: 0.92 (23/25, browser-engine differential).
BASELINE_RECALL = 0.92


@pytest.fixture
async def result() -> BenchmarkResult:
    return await run_benchmark()


def test_counts_match_manifest(result: BenchmarkResult) -> None:
    vuln = sum(1 for e in MANIFEST if e.expected == "vuln")
    safe = sum(1 for e in MANIFEST if e.expected == "safe")
    assert result.total_endpoints == len(MANIFEST) == 42
    assert result.vuln_total == vuln == 25
    assert result.safe_total == safe == 17
    assert len(result.endpoints) == len(MANIFEST)


def test_recall_meets_baseline(result: BenchmarkResult) -> None:
    assert result.recall >= BASELINE_RECALL
    assert result.vuln_confirmed == 23


def test_zero_false_positives(result: BenchmarkResult) -> None:
    assert result.false_positives == 0
    assert result.safe_findings_any_tier == 0
    assert result.precision == 1.0
    assert result.passed is True
    # Spelled out: not one safe endpoint produced a finding at any tier.
    for e in result.endpoints:
        if e.expected == "safe":
            assert not e.detected, f"{e.path} must stay silent"


def test_every_validator_idiom_is_bypassed(result: BenchmarkResult) -> None:
    # Each distinct validator idiom with a vulnerable endpoint is confirmed on
    # at least one of its endpoints (the JS-sink endpoints are the only misses).
    idioms = {e.validator for e in MANIFEST if e.expected == "vuln" and e.validator}
    confirmed_idioms = {
        r.validator for r in result.by_validator if r.confirmed > 0
    }
    assert idioms <= confirmed_idioms


async def test_deterministic(result: BenchmarkResult) -> None:
    again = await run_benchmark()
    # Verdicts and all counts are stable run to run (nonce values aside).
    assert result_to_dict(result) == result_to_dict(again)


def test_results_json_schema(result: BenchmarkResult, tmp_path: Path) -> None:
    json_path, md_path = write_results(result, tmp_path / "out")
    data = json.loads(json_path.read_text())
    for key in (
        "recall",
        "vuln_total",
        "vuln_confirmed",
        "false_positives",
        "safe_findings_any_tier",
        "precision",
        "per_tier",
        "by_validator",
        "target_requests",
        "endpoints",
    ):
        assert key in data, f"results.json missing {key}"
    assert isinstance(data["endpoints"], list)
    row = data["endpoints"][0]
    assert {"path", "expected", "confirmed", "tier"} <= set(row)
    assert md_path.read_text().startswith("_Results on a self-authored")


def test_markdown_table_reflects_numbers(result: BenchmarkResult) -> None:
    md = result_to_markdown(result)
    assert f"{result.vuln_confirmed}/{result.vuln_total}" in md
    assert "False positives" in md


# --- Step 9: the default gate excludes fuzz-only; fuzz gate is separate ------


def test_default_benchmark_excludes_every_fuzz_only_endpoint(result: BenchmarkResult) -> None:
    # The default recall/FP numbers are computed on the 42-endpoint set only; no
    # fuzz-only endpoint is scored there, so the baseline denominator is intact.
    fuzz_paths = {e.path for e in FUZZ_MANIFEST}
    scored = {e.path for e in result.endpoints}
    assert scored.isdisjoint(fuzz_paths)
    assert result.total_endpoints == 42


@pytest.fixture
async def fuzz_result() -> FuzzBenchmarkResult:
    return await run_fuzz_benchmark()


def test_fuzz_mode_confirms_every_fuzz_only_vuln(fuzz_result: FuzzBenchmarkResult) -> None:
    # Active-fuzz synthesizes candidates for the bare paramless endpoints and
    # confirms each one: a query sink reached via an injected param, a path sink,
    # and an X-Forwarded-Host sink.
    fuzz_vuln = sum(1 for e in FUZZ_MANIFEST if e.expected == "vuln")
    assert fuzz_result.vuln_total == fuzz_vuln == 3
    assert fuzz_result.vuln_confirmed == fuzz_result.vuln_total
    assert fuzz_result.synth_candidates > 0
    confirmed_paths = {e.path for e in fuzz_result.endpoints if e.confirmed}
    assert confirmed_paths == {"/fuzz/query_sink", "/fuzz/path_sink", "/fuzz/header_sink"}


def test_fuzz_mode_is_zero_fp_on_safe_decoys(fuzz_result: FuzzBenchmarkResult) -> None:
    # The non-negotiable half: not one synthetic candidate turns a safe decoy,
    # at any tier.
    fuzz_safe = sum(1 for e in FUZZ_MANIFEST if e.expected == "safe")
    assert fuzz_result.safe_total == fuzz_safe == 2
    assert fuzz_result.false_positives == 0
    assert fuzz_result.safe_findings_any_tier == 0
    assert fuzz_result.passed is True
    for e in fuzz_result.endpoints:
        if e.expected == "safe":
            assert not e.detected, f"{e.path} must stay silent under fuzz"


async def test_fuzz_benchmark_is_deterministic(fuzz_result: FuzzBenchmarkResult) -> None:
    again = await run_fuzz_benchmark()
    assert fuzz_result == again
