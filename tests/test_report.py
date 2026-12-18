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


def test_post_request_details_are_saved_for_reproduction(tmp_path: Path) -> None:
    import base64

    from redirectible.engine.finding import Severity
    from redirectible.report.bundle import _repro_sh, _request_http, write_finding_bundle

    body = b'{"next":"https://evil.example/nonce"}'
    finding = Finding(
        target="https://app.example/redirect",
        param="next",
        payload="https://evil.example/nonce",
        confidence_tier=Tier.L2_CHAIN,
        severity=Severity.MEDIUM,
        final_host="evil.example",
        injection="body_json:post",
        request_method="POST",
        request_headers={
            "content-type": "application/json",
            "x-session": "[REDACTED]",
        },
        request_body_b64=base64.b64encode(body).decode("ascii"),
    )

    request = _request_http(finding)
    assert request.startswith("POST /redirect HTTP/1.1\r\n")
    assert "\\r\\n" in request
    assert "\\\\r\\\\n" not in request
    assert "content-type: application/json" in request
    assert "x-session: [REDACTED]" in request
    assert request.endswith(body.decode())

    script = _repro_sh(finding)
    assert "--request POST" in script
    assert "--data-binary @request-body.bin" in script
    assert "[REDACTED]" not in script
    assert "Supply them manually" in script
    assert "x-session" in script

    bundle = write_finding_bundle(finding, tmp_path / "findings")
    assert (bundle.directory / "request-body.bin").read_bytes() == body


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


# --- active-fuzz provenance (CP4) -------------------------------------------


def _synthetic_finding(synthetic: bool) -> Finding:
    from redirectible.engine.finding import Severity

    return Finding(
        target="https://shop.test/go",
        param="next",
        payload="https://evil.test/@canary",
        surface="location",
        confidence_tier=Tier.L2_CHAIN,
        severity=Severity.MEDIUM,
        final_host="evil.test",
        synthetic=synthetic,
    )


def test_poc_labels_injected_param_for_synthetic_finding() -> None:
    md = render_poc(_synthetic_finding(True))
    assert "INJECTED by scanner" in md
    assert "not observed in the target's own URLs" in md
    assert "Provenance" in md


def test_poc_has_no_injected_label_for_observed_finding() -> None:
    md = render_poc(_synthetic_finding(False))
    assert "INJECTED" not in md
    assert "Provenance" not in md


def test_sarif_marks_synthetic_origin() -> None:
    sarif = to_sarif([_synthetic_finding(True), _synthetic_finding(False)])
    results = sarif["runs"][0]["results"]
    injected = next(r for r in results if r["properties"]["synthetic"])
    observed = next(r for r in results if not r["properties"]["synthetic"])
    assert "INJECTED by scanner" in injected["message"]["text"]
    assert "INJECTED" not in observed["message"]["text"]


def test_findings_json_carries_synthetic_flag(tmp_path: Path) -> None:
    rp = write_report([_synthetic_finding(True)], tmp_path / "report")
    raw = json.loads(rp.findings_json.read_text())
    assert raw[0]["synthetic"] is True
    restored = Finding.model_validate(raw[0])
    assert restored.synthetic is True


def test_console_table_shows_injected_origin() -> None:
    from rich.console import Console

    from redirectible.report.console import summary_table

    con = Console(width=200, record=True)
    con.print(summary_table([_synthetic_finding(True)]))
    text = con.export_text()
    assert "injected" in text


async def test_no_findings_writes_empty_report(tmp_path: Path) -> None:
    rp = write_report([], tmp_path / "empty")
    assert rp.bundles == []
    assert json.loads(rp.findings_json.read_text()) == []
    sarif = json.loads(rp.sarif.read_text())
    assert sarif["runs"][0]["results"] == []
