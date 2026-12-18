"""Textual Pilot tests for the live TUI, driven entirely offline.

CI cannot show a live screen, so these prove the live behaviour headlessly: a
run against the in-process lab streams confirmed findings into the table, the
source checkboxes change the active source set the run uses, the Max-URLs field
reaches the crawler, the All / Passive-only ticks map to the right keys, and
Stop drains the pipeline to a complete result.

Everything runs against the ASGI lab through :func:`assemble_sources` and
``run_hunt_stream`` -- the same pipeline the CLI drives -- so no scan logic is
duplicated and no network is touched.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from textual.widgets import Checkbox, DataTable, Input

from redirectible.canary.sink import create_sink_app
from redirectible.differential.origin import Origin
from redirectible.discovery.active import CrawlSource
from redirectible.engine.finding import Finding
from redirectible.engine.hunt import HuntResult
from redirectible.engine.pipeline import Stat, run_hunt_stream
from redirectible.engine.probe import AsgiFetcher, ProbeConfig, ProbeScheduler
from redirectible.engine.scanner import Scanner
from redirectible.engine.scope import Scope, ScopedFetcher, ScopeView
from redirectible.lab.app import create_app
from redirectible.lab.manifest import CANARY_HOST
from redirectible.tui import RedirectibleTUI, RunConfig, assemble_sources

_HOST = "trusted.com"
_START = f"https://{_HOST}/"


def _lab_scoped() -> ScopedFetcher:
    sched = ProbeScheduler(
        AsgiFetcher(create_app()), ProbeConfig(concurrency=8, per_host_interval=0.0)
    )
    return ScopedFetcher(sched, Scope.resolve(_HOST))


def _lab_scanner(scoped: ScopedFetcher) -> Scanner:
    return Scanner(
        lab_fetcher=scoped,
        canary_host=CANARY_HOST,
        canary_fetcher=AsgiFetcher(create_sink_app(), "canary"),
        canary_base="http://canary",
    )


async def _lab_runner(
    config: RunConfig,
    *,
    on_finding: object,
    on_stat: object,
    progress: object,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    """A runner that drives the real streaming pipeline against the ASGI lab."""
    scope = Scope.resolve(_HOST)
    scoped = _lab_scoped()
    scanner = _lab_scanner(scoped)
    sources = assemble_sources(config.sources, scoped=scoped, start=_START, config=config)
    from typing import cast

    from redirectible.tui import FindingFn, ProgressFn, StatFn

    return await run_hunt_stream(
        scope=scope,
        sources=sources,
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=config.workers,
        queue_size=config.queue_size,
        max_candidates=config.max_candidates,
        progress=cast(ProgressFn, progress),
        on_finding=cast(FindingFn, on_finding),
        on_stat=cast(StatFn, on_stat),
        shutdown=shutdown,
    )


def _tick(app: RedirectibleTUI, selector: str, value: bool = True) -> None:
    app.query_one(selector, Checkbox).value = value


def _set(app: RedirectibleTUI, selector: str, value: str) -> None:
    app.query_one(selector, Input).value = value


async def test_run_streams_confirmed_findings_into_the_table() -> None:
    app = RedirectibleTUI(runner=_lab_runner)
    async with app.run_test(size=(160, 50)) as pilot:
        _set(app, "#target", _HOST)
        _tick(app, "#authorized")
        for key in ("crawl", "sitemap", "js"):
            _tick(app, f"#src-{key}")
        await pilot.click("#start")
        await pilot.pause()  # let the button handler start the task
        assert app._run_task is not None
        await app._run_task
        await pilot.pause()

        table = app.query_one("#findings", DataTable)
        assert table.row_count > 0, "expected findings to stream into the table"
        assert app.last_result is not None
        confirmed = [f for f in app.last_result.findings if f.confirmed]
        assert confirmed, "expected at least one confirmed finding from the lab"
        assert any("/vuln/startswith" in f.target for f in confirmed)
        # The live confirmed counter matches the engine's own tally.
        assert app._confirmed_count == len(confirmed)


async def test_source_checkboxes_change_the_active_source_set() -> None:
    app = RedirectibleTUI(runner=_lab_runner)
    async with app.run_test(size=(160, 50)) as pilot:
        _set(app, "#target", _HOST)
        _tick(app, "#authorized")
        _tick(app, "#src-sitemap")
        assert app.read_config() is not None
        assert app.read_config().sources == ("sitemap",)  # type: ignore[union-attr]

        _tick(app, "#src-crawl")
        # Canonical CLI order, not tick order.
        assert app.read_config().sources == ("crawl", "sitemap")  # type: ignore[union-attr]
        await pilot.pause()


async def test_max_urls_field_feeds_the_crawler() -> None:
    app = RedirectibleTUI(runner=_lab_runner)
    async with app.run_test(size=(160, 50)) as pilot:
        _set(app, "#target", _HOST)
        _tick(app, "#authorized")
        _tick(app, "#src-crawl")
        _set(app, "#max-urls", "7")
        config = app.read_config()
        assert config is not None
        assert config.max_urls == 7
        await pilot.pause()

    # And that cap reaches the CrawlSource the run actually builds.
    sources = assemble_sources(("crawl",), scoped=_lab_scoped(), start=_START, config=config)
    crawl = next(s for s in sources if isinstance(s, CrawlSource))
    assert crawl.max_urls == 7


async def test_all_and_passive_only_ticks_map_to_keys() -> None:
    app = RedirectibleTUI(runner=_lab_runner)
    async with app.run_test(size=(160, 50)) as pilot:
        _set(app, "#target", _HOST)
        _tick(app, "#authorized")

        _tick(app, "#src-all")
        assert app.read_config().sources == (  # type: ignore[union-attr]
            "w",
            "cc",
            "urlscan",
            "otx",
            "crawl",
            "sitemap",
            "js",
        )

        _tick(app, "#src-passive-only")
        assert app.read_config().sources == (  # type: ignore[union-attr]
            "w",
            "cc",
            "urlscan",
            "otx",
        )
        await pilot.pause()


class _SlowSource:
    """Yields in-scope candidate URLs slowly, so Stop lands mid-run."""

    key = "slow"

    async def urls(self, scope: ScopeView) -> AsyncIterator[str]:
        for i in range(50):
            yield f"https://{_HOST}/vuln/startswith?next=/x{i}"
            await asyncio.sleep(0.02)


async def _slow_lab_runner(
    config: RunConfig,
    *,
    on_finding: object,
    on_stat: object,
    progress: object,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    scope = Scope.resolve(_HOST)
    scoped = _lab_scoped()
    scanner = _lab_scanner(scoped)
    from typing import cast

    from redirectible.tui import FindingFn, ProgressFn, StatFn

    return await run_hunt_stream(
        scope=scope,
        sources=[_SlowSource()],
        scanner=scanner,
        trusted_base=Origin("https", _HOST),
        scoped=scoped,
        workers=config.workers,
        queue_size=config.queue_size,
        max_candidates=config.max_candidates,
        progress=cast(ProgressFn, progress),
        on_finding=cast(FindingFn, on_finding),
        on_stat=cast(StatFn, on_stat),
        shutdown=shutdown,
    )


async def test_stop_drains_the_pipeline_to_a_complete_result() -> None:
    app = RedirectibleTUI(runner=_slow_lab_runner)
    async with app.run_test(size=(160, 50)) as pilot:
        _set(app, "#target", _HOST)
        _tick(app, "#authorized")
        _tick(app, "#src-crawl")
        # Driven through the handlers directly so the test is deterministic
        # (no reliance on wall-clock timing): Start marks the run in flight,
        # the slow source keeps it in flight, Stop signals the drain.
        app._start_run()
        assert app._hunt_running
        assert app._stop_event is not None
        await pilot.pause()  # let the task start and the source begin yielding
        app._stop_run()
        assert app._stop_event.is_set()
        assert app._run_task is not None
        await app._run_task  # the graceful drain runs to completion
        await pilot.pause()

        # A stopped run still returns a valid result and raised no error.
        assert app.last_error is None
        assert app.last_result is not None
        assert isinstance(app.last_result, HuntResult)
        assert not app._hunt_running


def test_stat_dataclass_is_pure_telemetry() -> None:
    # A funnel stat carries the running totals; a source stat the per-source count.
    funnel = Stat(kind="funnel", discovered=10, candidates=4, scanning=2)
    assert (funnel.discovered, funnel.candidates, funnel.scanning) == (10, 4, 2)
    source = Stat(kind="source", source="crawl", source_urls=12)
    assert source.source == "crawl" and source.source_urls == 12


def test_finding_fn_alias_is_exported() -> None:
    # Guards the public callback aliases the runner protocol depends on.
    from redirectible.tui import FindingFn, HuntRunner, ProgressFn, StatFn

    assert FindingFn is not None and StatFn is not None
    assert ProgressFn is not None and HuntRunner is not None
    assert Finding is not None
