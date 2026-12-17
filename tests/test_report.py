"""Evidence-bundle, SARIF, and findings.json tests.

These run a full offline scan of the vulnerable lab (via the canary sink) so the
report writers are exercised on real Finding objects, then assert the bundle is
complete and submittable, the SARIF is well-formed with one result per finding,
and findings.json round-trips back through the Finding model.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from redirectible.canary.sink import create_sink_app
from redirectible.differential.origin import Origin
from redirectible.engine.finding import Finding
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner, ScanTarget
from redirectible.engine.verify import Tier
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST, MANIFEST
from redirectible.report import to_sarif, write_report
from redirectible.report.bundle import bundle_dirname
from redirectible.report.poc import render_poc

TRUSTED_BASE = Origin("https", "trusted.com", None)


async def _scan_lab() -> list[Finding]:
    lab = ProbeScheduler(
        AsgiFetcher(create_app(), "lab.test"), ProbeConfig(per_host_interval=0.0)
    )
    canary = ProbeScheduler(
        AsgiFetcher(create_sink_app(), "canary"), ProbeConfig(per_host_interval=0.0)
    )
    scanner = Scanner(lab_fetcher=lab, canary_host=CANARY_HOST, canary_fetcher=canary)
    targets = [
        ScanTarget(
            "http://lab.test" + e.path,
            e.param,
            TRUSTED_BASE,
            {e.requires_header[0]: e.requires_header[1]} if e.requires_header else None,
        )
        for e in MANIFEST
        if e.expected == "vuln"
    ]
    return await scanner.scan(targets)


@pytest.fixture
async def findings() -> list[Finding]:
    return await _scan_lab()


def test_bundle_dirnames_are_unique(findings: list[Finding]) -> None:
    confirmed = [f for f in findings if f.confirmed]
    names = [bundle_dirname(f) for f in confirmed]
    assert len(names) == len(set(names)), "bundle dirs must not collide"


async def test_bundle_is_complete(findings: list[Finding], tmp_path: Path) -> None:
    rp = write_report(findings, tmp_path / "report")
    confirmed = [f for f in findings if f.confirmed]
    assert len(rp.bundles) == len(confirmed)

    required = {"poc.md", "request.http", "response.http", "chain.json", "repro.sh"}
    for bundle in rp.bundles:
        present = {p.name for p in bundle.directory.iterdir()}
        assert required <= present, f"{bundle.directory.name} missing {required - present}"

    # L4 findings carry the out-of-band proof line.
    for f in confirmed:
        if f.confidence_tier >= Tier.L4_OOB_PROVEN:
            d = rp.out_dir / "findings" / bundle_dirname(f)
            assert (d / "canary_hit.json").is_file()
            hit = json.loads((d / "canary_hit.json").read_text())
            assert hit["nonce"] == f.canary_nonce


def test_poc_contains_payload_and_tier(findings: list[Finding]) -> None:
    confirmed = [f for f in findings if f.confirmed]
    assert confirmed
    for f in confirmed:
        md = render_poc(f)
        assert f.payload in md
        assert f.confidence_tier.name in md
        assert f.param is None or f.param in md


def test_sarif_is_wellformed_one_result_per_finding(findings: list[Finding]) -> None:
    sarif = to_sarif(findings)
    # Round-trips through JSON (no non-serializable objects).
    reparsed = json.loads(json.dumps(sarif))
    assert reparsed["version"] == "2.1.0"
    assert reparsed["$schema"]
    run = reparsed["runs"][0]
    assert run["tool"]["driver"]["name"] == "redirectible"
    assert len(run["results"]) == len(findings)
    for result in run["results"]:
        assert result["ruleId"] in {"CWE-601", "CWE-79"}
        assert result["level"] in {"note", "warning", "error"}
        assert result["message"]["text"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    # Every ruleId used is declared in the driver's rules.
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    used = {r["ruleId"] for r in run["results"]}
    assert used <= declared


async def test_findings_json_round_trips(findings: list[Finding], tmp_path: Path) -> None:
    rp = write_report(findings, tmp_path / "report")
    raw = json.loads(rp.findings_json.read_text())
    assert len(raw) == len(findings)
    restored = [Finding.model_validate(item) for item in raw]
    assert [f.target for f in restored] == [f.target for f in findings]
    assert [f.confidence_tier for f in restored] == [f.confidence_tier for f in findings]


async def test_no_findings_writes_empty_report(tmp_path: Path) -> None:
    rp = write_report([], tmp_path / "empty")
    assert rp.bundles == []
    assert json.loads(rp.findings_json.read_text()) == []
    sarif = json.loads(rp.sarif.read_text())
    assert sarif["runs"][0]["results"] == []
