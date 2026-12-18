"""CLI tests: scan/verify/version plus the scope and authorization gates.

The target fetcher is monkeypatched to the in-process lab so no network is
touched; the canary defaults to the in-process sink. ``--trusted-base`` points
the engine at the origin the lab's validators trust (``trusted.com``).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import redirectible.cli as cli
from redirectible.engine.probe import AsgiFetcher, Fetcher
from redirectible.lab.app import create_app

LAB_URL = "http://lab.test/vuln/startswith"
TRUSTED = "https://trusted.com"


class _CountingTarget:
    """Wraps the lab fetcher and counts how many were constructed."""

    built = 0


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture(autouse=True)
def isolate_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Fresh, empty authorization state for every test.
    monkeypatch.setenv("REDIRECTIBLE_CONFIG_DIR", str(tmp_path / "cfg"))


@pytest.fixture
def lab_target(monkeypatch: pytest.MonkeyPatch) -> Iterator[_CountingTarget]:
    counter = _CountingTarget()
    counter.built = 0

    async def fake_target(url: str, stack: AsyncExitStack) -> Fetcher:
        counter.built += 1
        return AsgiFetcher(create_app(), "lab.test")

    monkeypatch.setattr(cli, "build_target_fetcher", fake_target)
    yield counter


def test_cli_scope_is_exact_by_default_and_subdomains_are_opt_in() -> None:
    exact = cli._load_scope("https://example.com", None)
    assert exact.allows("https://example.com/")
    assert not exact.allows("https://api.example.com/")

    expanded = cli._load_scope(
        "https://example.com", None, include_subdomains=True
    )
    assert expanded.allows("https://example.com/")
    assert expanded.allows("https://api.example.com/")


def test_payload_packs_cli_lists_versioned_techniques(runner: CliRunner) -> None:
    res = runner.invoke(cli.app, ["payload-packs"])
    assert res.exit_code == 0, res.stdout
    assert "url-authority v1.0.0 [stable]" in res.stdout
    assert "whatwg-control-strip v0.1.0 [experimental]" in res.stdout
    assert "L3_BROWSER" in res.stdout
    assert "tests/test_mutators.py" in res.stdout


def test_payload_packs_cli_json_is_machine_readable(runner: CliRunner) -> None:
    import json

    res = runner.invoke(cli.app, ["payload-packs", "--json"])
    assert res.exit_code == 0, res.stdout
    document = json.loads(res.stdout)
    assert document["schema_version"] == "1.0.0"
    assert any(pack["id"] == "canonicalization" for pack in document["packs"])
    experimental = next(
        pack for pack in document["packs"] if pack["id"] == "whatwg-control-strip"
    )
    assert experimental["status"] == "experimental"
    assert all(
        source.startswith("https://")
        for technique in document["techniques"]
        for source in technique["source_urls"]
    )


def test_browser_required_payload_pack_is_rejected_before_network(
    runner: CliRunner, lab_target: _CountingTarget
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL, "--param", "next", "--authorized",
            "--payload-pack", "whatwg-control-strip",
        ],
    )
    assert res.exit_code == 2
    # Rich/Typer formats parameter errors differently across versions.
    # The invariant is that validation refuses before network setup.
    assert lab_target.built == 0


def test_stable_payload_pack_can_be_opted_into_without_browser(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    out = tmp_path / "pack-report"
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL, "--param", "next", "--trusted-base", TRUSTED,
            "--authorized", "--rate", "0", "--payload-pack", "url-authority",
            "--pack-max", "1", "--out", str(out),
        ],
    )
    assert res.exit_code == 0, res.output
    assert lab_target.built == 1
    assert (out / "findings.json").is_file()



def test_research_sources_cli_lists_provenance_and_unvalidated_ideas(
    runner: CliRunner,
) -> None:
    res = runner.invoke(cli.app, ["research-sources"])
    assert res.exit_code == 0, res.output
    assert "CVE-2026-53437" in res.output
    assert "bug_bounty_aggregator" in res.output
    assert "research_only" in res.output


def test_research_sources_cli_json_is_machine_readable(runner: CliRunner) -> None:
    import json

    res = runner.invoke(cli.app, ["research-sources", "--json"])
    assert res.exit_code == 0, res.output
    document = json.loads(res.stdout)
    assert document["schema_version"] == "1.0.0"
    assert len(document["sources"]) >= 20
    assert any(
        source["id"] == "authlib-cve-2026-41479"
        for source in document["sources"]
    )



def test_version(runner: CliRunner) -> None:
    from importlib.metadata import version as _v

    res = runner.invoke(cli.app, ["version"])
    assert res.exit_code == 0
    assert res.stdout.strip() == _v("redirectible")


def _record_run_web(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, bool]]:
    """Stub ``run_web`` so no server starts; return the list it records into."""
    import redirectible.web as web

    calls: list[tuple[int, bool]] = []

    def fake(port: int = 8090, *, open_browser: bool = True) -> None:
        calls.append((port, open_browser))

    monkeypatch.setattr(web, "run_web", fake)
    return calls


def test_bare_invocation_starts_dashboard(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Bare `redirectible` (no subcommand) runs the dashboard on the default
    # port, opening a browser by default. run_web is stubbed so no server starts.
    calls = _record_run_web(monkeypatch)
    res = runner.invoke(cli.app, [])
    assert res.exit_code == 0
    assert calls == [(8090, True)]


def test_no_open_flag_passes_open_browser_false(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _record_run_web(monkeypatch)
    res = runner.invoke(cli.app, ["--no-open", "--port", "9000"])
    assert res.exit_code == 0
    assert calls == [(9000, False)]


def test_subcommand_does_not_start_the_server(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real subcommand dispatches to its command; the root callback must not
    # start the dashboard. version still prints normally.
    calls = _record_run_web(monkeypatch)
    res = runner.invoke(cli.app, ["version"])
    assert res.exit_code == 0
    assert calls == []
    from importlib.metadata import version as _v

    assert res.stdout.strip() == _v("redirectible")


def test_web_command_forwards_open_browser(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `redirectible web` behaves like the bare invocation: opens a browser by
    # default, and --no-open turns it off.
    calls = _record_run_web(monkeypatch)
    assert runner.invoke(cli.app, ["web"]).exit_code == 0
    assert runner.invoke(cli.app, ["web", "--no-open"]).exit_code == 0
    assert calls == [(8090, True), (8090, False)]


def test_scan_lab_produces_findings_and_bundle(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    out = tmp_path / "report"
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL,
            "--param", "next",
            "--trusted-base", TRUSTED,
            "--authorized",
            "--rate", "0",
            "--out", str(out),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert lab_target.built == 1
    findings_dir = out / "findings"
    assert findings_dir.is_dir()
    bundles = list(findings_dir.iterdir())
    assert len(bundles) >= 1
    assert (out / "findings.json").is_file()
    assert (out / "report.sarif").is_file()
    assert "confirmed" in res.stdout


def test_scan_discovery_default_finds_present_param(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    out = tmp_path / "report"
    res = runner.invoke(
        cli.app,
        [
            "scan", "http://lab.test/vuln/startswith?next=/x",
            "--trusted-base", TRUSTED,
            "--authorized",
            "--rate", "0",
            "--max-candidates", "5",
            "--out", str(out),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert (out / "findings").is_dir()


def test_verify_prints_tier(runner: CliRunner, lab_target: _CountingTarget) -> None:
    res = runner.invoke(
        cli.app,
        [
            "verify", LAB_URL,
            "--param", "next",
            "--payload", "https://trusted.com@evil.example/x",
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert res.stdout.strip() in {"L2_CHAIN", "L4_OOB_PROVEN", "L1_HEADER"}


def test_scope_gate_refuses_off_scope_target(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("good.com\n")
    res = runner.invoke(
        cli.app,
        [
            "scan", "https://evil.example/x",
            "--scope", str(scope_file),
            "--authorized",
            "--rate", "0",
        ],
    )
    assert res.exit_code == 2
    assert "out of scope" in res.stdout
    assert "No request sent" in res.stdout
    # The decisive guarantee: no fetcher was even constructed.
    assert lab_target.built == 0


def test_auth_gate_blocks_without_ack(
    runner: CliRunner, lab_target: _CountingTarget
) -> None:
    res = runner.invoke(
        cli.app,
        ["scan", LAB_URL, "--param", "next", "--trusted-base", TRUSTED, "--rate", "0"],
        input="n\n",
    )
    assert res.exit_code == 3
    assert "Aborted" in res.stdout
    assert lab_target.built == 0


def test_auth_gate_proceeds_with_flag_and_persists(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    from redirectible.engine.scope import authorization_recorded

    assert authorization_recorded() is False
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL, "--param", "next", "--trusted-base", TRUSTED,
            "--authorized", "--rate", "0", "--out", str(tmp_path / "r"),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert authorization_recorded() is True  # recorded once for the machine


@pytest.mark.parametrize("flag", ["--no-browser", "--browser"])
def test_scan_browser_toggle(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path, flag: str
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL, "--param", "next", "--trusted-base", TRUSTED,
            "--authorized", "--rate", "0", flag, "--out", str(tmp_path / f"r{flag}"),
        ],
    )
    # --browser attaches the L3 check, which degrades to SKIPPED without
    # Chromium; both modes must complete cleanly.
    assert res.exit_code == 0, res.stdout


def test_bench_runs_and_writes(runner: CliRunner, tmp_path: Path) -> None:
    out = tmp_path / "bench"
    res = runner.invoke(cli.app, ["bench", "--out", str(out), "--min-recall", "0.5"])
    assert res.exit_code == 0, res.stdout
    assert (out / "results.json").is_file()
    assert (out / "summary.md").is_file()
    assert "Recall" in res.stdout


def test_bench_regression_gate_fails(runner: CliRunner, tmp_path: Path) -> None:
    res = runner.invoke(
        cli.app, ["bench", "--out", str(tmp_path / "b"), "--min-recall", "0.999"]
    )
    assert res.exit_code == 1
    assert "REGRESSION" in res.stdout


# --- hunt --------------------------------------------------------------------


def test_select_sources_default_is_all() -> None:
    assert cli._select_sources(None, passive_only=False) == list(cli._ALL_SOURCES)


def test_select_sources_passive_only() -> None:
    got = cli._select_sources(None, passive_only=True)
    assert got == ["w", "cc", "urlscan", "otx"]


def test_select_sources_explicit_subset_keeps_stable_order() -> None:
    got = cli._select_sources("js,crawl,w", passive_only=False)
    assert got == ["w", "crawl", "js"]


def test_select_sources_passive_only_narrows_explicit_subset() -> None:
    got = cli._select_sources("w,crawl,sitemap,otx", passive_only=True)
    assert got == ["w", "otx"]


def test_select_sources_unknown_raises() -> None:
    import typer

    with pytest.raises(typer.BadParameter):
        cli._select_sources("w,bogus", passive_only=False)


def test_drop_passive_for_ip_strips_passive_and_keeps_active() -> None:
    kept, skipped = cli.drop_passive_for_ip(["w", "cc", "crawl", "sitemap", "js"], "127.0.0.1")
    assert kept == ["crawl", "sitemap", "js"]
    assert skipped is True


def test_drop_passive_for_ip_leaves_domain_targets_untouched() -> None:
    keys = ["w", "cc", "crawl"]
    kept, skipped = cli.drop_passive_for_ip(keys, "example.com")
    assert kept == keys
    assert skipped is False


def test_drop_passive_for_ip_no_passive_selected_is_not_a_skip() -> None:
    kept, skipped = cli.drop_passive_for_ip(["crawl", "js"], "localhost")
    assert kept == ["crawl", "js"]
    assert skipped is False  # nothing to skip even though host is loopback


def test_hunt_runs_against_lab_active_sources(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "hunt",
            "trusted.com",
            "--sources",
            "crawl,sitemap,js",
            "--authorized",
            "--rate",
            "0",
            "--out",
            str(tmp_path / "hunt"),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert "recon" in res.stdout.lower()
    assert "candidate" in res.stdout.lower()
    assert (tmp_path / "hunt").is_dir()


def test_hunt_max_depth_defaults_to_ten_and_zero_is_unbounded(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # _run_hunt imports CrawlSource at call time, so patching the module it
    # imports from captures the max_depth it builds the crawler with.
    import redirectible.discovery.active as active

    real = active.CrawlSource
    captured: list[int | None] = []

    def _spy(*args: Any, **kwargs: Any) -> Any:
        captured.append(kwargs.get("max_depth"))
        return real(*args, **kwargs)

    monkeypatch.setattr(active, "CrawlSource", _spy)

    base = ["hunt", "trusted.com", "--sources", "crawl", "--authorized", "--rate", "0"]

    captured.clear()
    res = runner.invoke(cli.app, [*base, "--out", str(tmp_path / "d")])
    assert res.exit_code == 0, res.stdout
    assert captured == [10]  # no --max-depth -> the new default

    captured.clear()
    res = runner.invoke(cli.app, [*base, "--max-depth", "0", "--out", str(tmp_path / "d0")])
    assert res.exit_code == 0, res.stdout
    assert captured == [None]  # 0 -> unbounded

    captured.clear()
    res = runner.invoke(cli.app, [*base, "--max-depth", "4", "--out", str(tmp_path / "d4")])
    assert res.exit_code == 0, res.stdout
    assert captured == [4]


def test_build_fuzz_defaults_off_with_builtin_params() -> None:
    from redirectible.discovery.param_wordlist import SYNTH_PARAMS

    off = cli._build_fuzz(False, None, 2000, 400)
    assert off.enabled is False
    assert off.synth_params == SYNTH_PARAMS
    assert off.max_synth_candidates == 2000
    assert off.max_endpoints == 400


def test_build_fuzz_params_override_parses_csv() -> None:
    cfg = cli._build_fuzz(True, "next, url ,,redirect", 10, 5)
    assert cfg.enabled is True
    assert cfg.synth_params == ("next", "url", "redirect")
    assert cfg.max_synth_candidates == 10
    assert cfg.max_endpoints == 5


def test_scan_fuzz_flag_runs_on_paramless_endpoint(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    out = tmp_path / "report"
    res = runner.invoke(
        cli.app,
        [
            "scan", LAB_URL,
            "--trusted-base", TRUSTED,
            "--authorized",
            "--rate", "0",
            "--fuzz",
            "--fuzz-params", "next,redirect_uri",
            "--out", str(out),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert (out / "findings.json").is_file()


def test_hunt_fuzz_flag_runs_against_lab(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "hunt", "trusted.com",
            "--sources", "crawl,sitemap,js",
            "--authorized",
            "--rate", "0",
            "--fuzz",
            "--out", str(tmp_path / "hunt"),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert (tmp_path / "hunt").is_dir()


def test_hunt_unknown_source_is_rejected(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    res = runner.invoke(
        cli.app,
        ["hunt", "trusted.com", "--sources", "nope", "--authorized", "--rate", "0"],
    )
    assert res.exit_code != 0


# --- hunt: feeds (--stdin / --targets-file) ---------------------------------

_FEED_URLS = (
    "https://trusted.com/vuln/startswith?next=https://trusted.com/x\n"
    "https://trusted.com/vuln/substring?url=https://trusted.com/y\n"
)


def test_hunt_targets_file_feeds_urls(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    feed = tmp_path / "urls.txt"
    feed.write_text(_FEED_URLS, encoding="utf-8")
    res = runner.invoke(
        cli.app,
        [
            "hunt",
            "trusted.com",
            "--targets-file",
            str(feed),
            "--authorized",
            "--rate",
            "0",
            "--out",
            str(tmp_path / "hunt"),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert "candidate" in res.stdout.lower()
    # Feed replaced discovery: the recon table shows the feed source, not crawl.
    assert "file" in res.stdout.lower()
    assert "crawl" not in res.stdout.lower()


def test_hunt_stdin_feeds_urls(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "hunt",
            "trusted.com",
            "--stdin",
            "--authorized",
            "--rate",
            "0",
            "--out",
            str(tmp_path / "hunt"),
        ],
        input=_FEED_URLS,
    )
    assert res.exit_code == 0, res.stdout
    assert "candidate" in res.stdout.lower()


def test_hunt_targets_file_missing_is_rejected(
    runner: CliRunner, lab_target: _CountingTarget, tmp_path: Path
) -> None:
    res = runner.invoke(
        cli.app,
        [
            "hunt",
            "trusted.com",
            "--targets-file",
            str(tmp_path / "nope.txt"),
            "--authorized",
            "--rate",
            "0",
        ],
    )
    assert res.exit_code != 0


def test_hunt_exposes_crawler_page_and_link_limits(
    runner: CliRunner,
    lab_target: _CountingTarget,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import redirectible.discovery.active as active

    real = active.CrawlSource
    captured: list[dict[str, Any]] = []

    def spy(*args: Any, **kwargs: Any) -> Any:
        captured.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(active, "CrawlSource", spy)
    res = runner.invoke(
        cli.app,
        [
            "hunt", "trusted.com",
            "--sources", "crawl",
            "--authorized",
            "--rate", "0",
            "--max-page-bytes", "12345",
            "--max-links-per-page", "77",
            "--out", str(tmp_path / "limits"),
        ],
    )

    assert res.exit_code == 0, res.stdout
    assert len(captured) == 1
    assert captured[0]["max_response_bytes"] == 12345
    assert captured[0]["max_links_per_page"] == 77
