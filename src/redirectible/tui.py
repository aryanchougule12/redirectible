"""Live interactive TUI for redirectible (``redirectible tui``).

This is a *front-end only*. It collects a target and run options, then drives
the existing streaming pipeline (:func:`redirectible.engine.pipeline.run_hunt_stream`)
and renders what that pipeline reports through its callbacks:

* ``on_stat``    -- per-source discovery counts and the discovery->candidate->scan
  funnel, live.
* ``on_finding`` -- each finding the instant it is produced; confirmed ones
  (tier >= L2) stream into the findings table.
* ``progress``   -- the same human progress lines the CLI prints.

No scan logic lives here. The pipeline does the work exactly as ``hunt --stream``
does; the TUI only reads its telemetry and shows it. Stop uses the pipeline's own
graceful ``shutdown`` event (the same drain Ctrl-C triggers on the CLI), so a run
stopped mid-flight still returns a complete, uncorrupted result.

The hunt itself is assembled by a :data:`HuntRunner`: the default builds real
network fetchers, and tests inject one that drives the in-process lab offline, so
the whole screen is exercisable under Textual's Pilot with no network.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    RichLog,
    Static,
)

from .engine.finding import Finding
from .engine.hunt import HuntResult
from .engine.pipeline import Stat

if TYPE_CHECKING:
    from .discovery.synth import FuzzConfig
    from .discovery.url_source import UrlSource
    from .engine.scope import ScopedFetcher

__all__ = [
    "HuntRunner",
    "RedirectibleTUI",
    "RunConfig",
    "assemble_sources",
    "live_hunt_runner",
    "run_tui",
]

# The source keys the pipeline/CLI already understand, with human labels for the
# checkboxes. Keys map straight onto the existing ``--sources`` selection.
_SOURCE_LABELS: tuple[tuple[str, str], ...] = (
    ("w", "Wayback"),
    ("cc", "CommonCrawl"),
    ("urlscan", "urlscan"),
    ("otx", "OTX"),
    ("crawl", "crawl"),
    ("sitemap", "sitemap"),
    ("js", "JS"),
)


@dataclass(frozen=True)
class RunConfig:
    """Everything a run needs, read off the form once when Start is pressed."""

    target: str
    sources: tuple[str, ...]
    max_urls: int
    max_depth: int | None
    render: bool
    rate: float
    concurrency: int
    workers: int
    max_candidates: int
    canary: str = "local"
    queue_size: int = 64
    #: Explicitly include the target host's subdomains. Exact-host is default.
    include_subdomains: bool = False
    #: Legacy narrow-scope override; retained for existing RunConfig callers.
    exact_host: bool = False
    out: Path = field(default_factory=lambda: Path("redirectible-report"))
    #: Active-fuzz settings. ``None`` means fuzz off (the default), so a run's
    #: behaviour is unchanged unless the dashboard explicitly enables it.
    fuzz: FuzzConfig | None = None


# A runner assembles scope/fetcher/scanner/sources for a config and drives the
# streaming pipeline with the given callbacks. The default is network-backed;
# tests pass one that builds the in-process lab.
FindingFn = Callable[[Finding], None]
StatFn = Callable[[Stat], None]
ProgressFn = Callable[[str], None]


class HuntRunner(Protocol):
    def __call__(
        self,
        config: RunConfig,
        *,
        on_finding: FindingFn,
        on_stat: StatFn,
        progress: ProgressFn,
        shutdown: asyncio.Event,
        promotions: asyncio.Queue[str] | None = None,
    ) -> Awaitable[HuntResult]: ...


def assemble_sources(
    keys: tuple[str, ...],
    *,
    scoped: ScopedFetcher,
    start: str,
    config: RunConfig,
    passive_client: object | None = None,
) -> list[UrlSource]:
    """Build the discovery sources for ``keys`` exactly as the hunt CLI does.

    The crawler is handed the TUI's Max-URLs field (``config.max_urls``) and
    ``--render`` toggle, so what the field says is what the crawler caps at.
    Passive sources need an HTTP client; active ones share the scope-locked
    fetcher.
    """
    from .cli import _ACTIVE_KEYS, _PASSIVE_KEYS
    from .discovery.active import CrawlSource, JsMineSource, SitemapSource
    from .discovery.passive import PASSIVE_SOURCES

    sources: list[UrlSource] = []
    passive_enabled = [k for k in keys if k in _PASSIVE_KEYS]
    if passive_enabled:
        if passive_client is None:
            raise ValueError("passive sources selected but no HTTP client was provided")
        import httpx

        assert isinstance(passive_client, httpx.AsyncClient)
        sources.extend(PASSIVE_SOURCES[k](passive_client) for k in passive_enabled)
    for key in (k for k in keys if k in _ACTIVE_KEYS):
        if key == "crawl":
            sources.append(
                CrawlSource(
                    scoped,
                    max_urls=config.max_urls,
                    max_depth=config.max_depth,
                    concurrency=config.concurrency,
                    start_url=start,
                    render=config.render,
                )
            )
        elif key == "sitemap":
            sources.append(SitemapSource(scoped, max_urls=config.max_urls, start_url=start))
        elif key == "js":
            sources.append(JsMineSource(scoped, start_url=start))
    return sources


async def live_hunt_runner(
    config: RunConfig,
    *,
    on_finding: FindingFn,
    on_stat: StatFn,
    progress: ProgressFn,
    shutdown: asyncio.Event,
    promotions: asyncio.Queue[str] | None = None,
) -> HuntResult:
    """Default runner: real network fetchers, driving the streaming pipeline.

    When ``promotions`` is given (the web dashboard passes a queue), the resolved
    scope is wrapped in a :class:`LiveScope` so an operator promote can widen it
    at runtime; the same live-scope instance backs both the fetch gate
    (``ScopedFetcher``) and the pipeline's scope check, so a promotion opens both
    at once. When ``promotions`` is ``None`` (CLI/batch), the frozen ``Scope`` is
    used throughout -- exactly today's path.
    """
    from contextlib import AsyncExitStack

    from .cli import _PASSIVE_KEYS as passive_keys
    from .cli import (
        _scoped_shared_limit,
        build_canary,
        build_passive_client,
        build_target_fetcher,
        drop_passive_for_ip,
    )
    from .differential.origin import Origin
    from .engine.pipeline import run_hunt_stream
    from .engine.scanner import Scanner
    from .engine.scope import LiveScope, Scope, ScopeView, record_authorization, target_host

    # The Authorized tick is the acknowledgement; the form will not start a run
    # without it, so record it here so the engine treats the host as authorized.
    record_authorization()

    resolved = Scope.resolve(
        config.target,
        exact_host=config.exact_host,
        include_subdomains=config.include_subdomains,
    )
    host = target_host(config.target)
    if not host or not resolved.allows_host(host):
        raise ValueError(f"target host {host!r} is out of scope ({resolved.describe()})")
    # One live-scope instance threads through the fetch gate and the pipeline so
    # a promote widens both; with no promotions queue the frozen scope is used
    # unchanged, keeping the CLI/batch path identical.
    scope: ScopeView = LiveScope(resolved) if promotions is not None else resolved
    progress(f"scope: {scope.describe()}")
    start = config.target if "://" in config.target else f"https://{config.target}"
    trusted_base = Origin("https", host)

    # Archives only return noise for an IP/loopback target: drop passive sources
    # (active crawl/sitemap/js stay) so the dashboard doesn't crawl junk.
    kept, skipped_passive_for_ip = drop_passive_for_ip(config.sources, host)
    source_keys = tuple(kept)
    if skipped_passive_for_ip:
        progress("passive sources skipped for IP/loopback target")

    async with AsyncExitStack() as stack:
        raw = await build_target_fetcher(start, stack)
        scoped = _scoped_shared_limit(
            raw, scope, rate=config.rate, concurrency=config.concurrency
        )
        canary_fetcher, canary_host, canary_base = await build_canary(config.canary, stack)
        scanner = Scanner(
            lab_fetcher=scoped,
            canary_host=canary_host,
            canary_fetcher=canary_fetcher,
            canary_base=canary_base,
        )
        passive_client = None
        if any(k in passive_keys for k in source_keys):
            passive_client = await build_passive_client(stack)
        sources = assemble_sources(
            source_keys,
            scoped=scoped,
            start=start,
            config=config,
            passive_client=passive_client,
        )
        result = await run_hunt_stream(
            scope=scope,
            sources=sources,
            scanner=scanner,
            trusted_base=trusted_base,
            scoped=scoped,
            workers=config.workers,
            queue_size=config.queue_size,
            max_candidates=config.max_candidates,
            fuzz=config.fuzz,
            progress=progress,
            on_finding=on_finding,
            on_stat=on_stat,
            shutdown=shutdown,
            promotions=promotions,
            crawl_concurrency=config.concurrency,
        )
        from .discovery.active import CrawlSource

        if any(isinstance(s, CrawlSource) and s.render_degraded for s in sources):
            progress(
                "headless render unavailable — static crawl only; "
                "install Playwright for JS sites"
            )
        return result


# --- Textual messages: callbacks run in the pipeline's coroutines and post
# these; the App handles them on its own loop and touches widgets there. --------


class FindingArrived(Message):
    def __init__(self, finding: Finding) -> None:
        self.finding = finding
        super().__init__()


class StatUpdate(Message):
    def __init__(self, stat: Stat) -> None:
        self.stat = stat
        super().__init__()


class ProgressLine(Message):
    def __init__(self, line: str) -> None:
        self.line = line
        super().__init__()


class RunFinished(Message):
    def __init__(self, result: HuntResult) -> None:
        self.result = result
        super().__init__()


class RunFailed(Message):
    def __init__(self, error: str) -> None:
        self.error = error
        super().__init__()


_SEVERITY_STYLE = {
    "Critical": "bold red",
    "High": "red",
    "Medium": "yellow",
    "Low": "dim",
}


class RedirectibleTUI(App[None]):
    """The live hunt screen."""

    TITLE = "redirectible"
    SUB_TITLE = "live open-redirect hunt"

    CSS = """
    #form { height: auto; padding: 1 1; border: round $accent; }
    #sources { height: auto; }
    #sources Checkbox { width: auto; margin-right: 1; }
    .field { width: 1fr; }
    #controls { height: auto; margin-top: 1; }
    #live { height: 1fr; }
    #left { width: 2fr; }
    #right { width: 3fr; }
    #funnel, #sources_live, #stats, #status { height: auto; border: round $panel; padding: 0 1; }
    #findings { height: 1fr; }
    #detail { height: 12; border: round $panel; padding: 0 1; }
    #log { height: 8; border: round $panel; }
    """

    def __init__(self, runner: HuntRunner | None = None) -> None:
        super().__init__()
        self._runner: HuntRunner = runner or live_hunt_runner
        self._stop_event: asyncio.Event | None = None
        self._run_task: asyncio.Task[None] | None = None
        self._hunt_running = False
        self._start_time = 0.0
        self._source_counts: dict[str, int] = {}
        self._funnel = Stat(kind="funnel")
        self._finding_count = 0
        self._confirmed_count = 0
        self._findings: list[Finding] = []
        #: set once a run begins, for tests and for the detail pane's poc path.
        self.last_config: RunConfig | None = None
        self.last_result: HuntResult | None = None
        self.last_error: str | None = None

    # --- layout -------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="form"):
            yield Input(placeholder="target host, e.g. example.com", id="target")
            with Horizontal(id="sources"):
                yield Checkbox("All", id="src-all")
                yield Checkbox("Passive only", id="src-passive-only")
                for key, label in _SOURCE_LABELS:
                    yield Checkbox(label, id=f"src-{key}")
            with Horizontal():
                yield Input(value="20000", id="max-urls", classes="field")
                yield Input(value="10", id="max-depth", classes="field")
                yield Input(value="5", id="rate", classes="field")
                yield Input(value="8", id="concurrency", classes="field")
                yield Input(value="4", id="workers", classes="field")
            with Horizontal(id="controls"):
                yield Checkbox("Headless render", id="render")
                yield Checkbox("I am authorized to test this target", id="authorized")
                yield Button("Start", id="start", variant="success")
                yield Button("Stop", id="stop", variant="error", disabled=True)
        with Horizontal(id="live"):
            with Vertical(id="left"):
                yield Static("No run yet.", id="status")
                yield Static("", id="sources_live")
                yield Static("", id="funnel")
                yield Static("", id="stats")
                yield RichLog(id="log", highlight=False, markup=True, wrap=True)
            with VerticalScroll(id="right"):
                table: DataTable[str] = DataTable(id="findings")
                table.cursor_type = "row"
                yield table
                yield Static("Select a finding to see its evidence.", id="detail")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings", DataTable)
        table.add_columns("Sev", "Tier", "Target", "Param", "Surface", "Canary")
        self._render_funnel()
        self._render_sources_live()
        self.set_interval(0.5, self._tick)

    # --- form -> config -----------------------------------------------------

    def _collect_source_keys(self) -> tuple[str, ...]:
        from .cli import _select_sources

        all_on = self.query_one("#src-all", Checkbox).value
        passive_only = self.query_one("#src-passive-only", Checkbox).value
        if all_on:
            csv: str | None = None  # None => every source, mirroring the CLI default
        else:
            ticked = [
                key
                for key, _ in _SOURCE_LABELS
                if self.query_one(f"#src-{key}", Checkbox).value
            ]
            csv = ",".join(ticked)
        return tuple(_select_sources(csv, passive_only=passive_only))

    def _int_field(self, selector: str, default: int) -> int:
        try:
            return int(self.query_one(selector, Input).value.strip())
        except ValueError:
            return default

    def _float_field(self, selector: str, default: float) -> float:
        try:
            return float(self.query_one(selector, Input).value.strip())
        except ValueError:
            return default

    def read_config(self) -> RunConfig | None:
        """Read the form into a :class:`RunConfig`, or set an error and return None."""
        target = self.query_one("#target", Input).value.strip()
        if not target:
            self._set_status("Enter a target host first.", error=True)
            return None
        if not self.query_one("#authorized", Checkbox).value:
            self._set_status("Tick the authorization box before running.", error=True)
            return None
        keys = self._collect_source_keys()
        if not keys:
            self._set_status("Select at least one source.", error=True)
            return None
        # A depth of 0 in the form means "no hop ceiling" -> None (unbounded).
        depth = self._int_field("#max-depth", 10)
        max_depth = None if depth == 0 else depth
        return RunConfig(
            target=target,
            sources=keys,
            max_urls=self._int_field("#max-urls", 20000),
            max_depth=max_depth,
            render=self.query_one("#render", Checkbox).value,
            rate=self._float_field("#rate", 5.0),
            concurrency=self._int_field("#concurrency", 8),
            workers=self._int_field("#workers", 4),
            max_candidates=200,
        )

    # --- run control --------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start":
            self._start_run()
        elif event.button.id == "stop":
            self._stop_run()

    def _start_run(self) -> None:
        if self._hunt_running:
            return
        config = self.read_config()
        if config is None:
            return
        self._reset_live()
        self.last_config = config
        self.last_result = None
        self.last_error = None
        self._hunt_running = True
        self._start_time = time.monotonic()
        self._stop_event = asyncio.Event()
        self.query_one("#start", Button).disabled = True
        self.query_one("#stop", Button).disabled = False
        self._set_status(f"Hunting {config.target} — {', '.join(config.sources)}")
        # Driven as a task on the app's own loop. The pipeline runs here and its
        # callbacks reach the UI by posting messages, which the app pumps on the
        # same loop; _drive swallows its own errors into a RunFailed message so
        # the task never carries an unretrieved exception.
        self._run_task = asyncio.create_task(self._drive(config, self._stop_event))

    def _stop_run(self) -> None:
        if self._stop_event is not None and not self._stop_event.is_set():
            self._stop_event.set()
            self._set_status("Stopping — draining in-flight candidates…")

    async def _drive(self, config: RunConfig, shutdown: asyncio.Event) -> None:
        def on_finding(f: Finding) -> None:
            self.post_message(FindingArrived(f))

        def on_stat(s: Stat) -> None:
            self.post_message(StatUpdate(s))

        def progress(line: str) -> None:
            self.post_message(ProgressLine(line))

        try:
            result = await self._runner(
                config,
                on_finding=on_finding,
                on_stat=on_stat,
                progress=progress,
                shutdown=shutdown,
            )
        except Exception as exc:  # surface the error in the UI, never crash the app
            self.post_message(RunFailed(f"{type(exc).__name__}: {exc}"))
            return
        self.post_message(RunFinished(result))

    # --- message handlers (run on the app loop) -----------------------------

    def on_finding_arrived(self, message: FindingArrived) -> None:
        f = message.finding
        self._finding_count += 1
        if f.confirmed:
            self._confirmed_count += 1
        self._findings.append(f)
        sev = f.severity.label
        table = self.query_one("#findings", DataTable)
        from rich.text import Text

        table.add_row(
            Text(sev, style=_SEVERITY_STYLE.get(sev, "")),
            f.confidence_tier.name,
            f.target,
            f.param or "-",
            f.surface or "-",
            "✓" if f.canary_seen else "",
        )
        self._show_detail(f)
        self._render_stats()

    def on_stat_update(self, message: StatUpdate) -> None:
        stat = message.stat
        if stat.kind == "source":
            if stat.source is not None:
                self._source_counts[stat.source] = stat.source_urls
            self._render_sources_live()
        elif stat.kind == "funnel":
            self._funnel = stat
            self._render_funnel()
        self._render_stats()

    def on_progress_line(self, message: ProgressLine) -> None:
        self.query_one("#log", RichLog).write(f"[dim]·[/dim] {message.line}")

    def on_run_finished(self, message: RunFinished) -> None:
        self.last_result = message.result
        self._finish()
        recon = message.result.recon
        self._set_status(
            f"Done — {len(message.result.findings)} finding(s), "
            f"{self._confirmed_count} confirmed; "
            f"{recon.discovered} discovered, {recon.candidates} candidates."
        )

    def on_run_failed(self, message: RunFailed) -> None:
        self.last_error = message.error
        self._finish()
        self._set_status(f"Failed: {message.error}", error=True)

    # --- rendering helpers --------------------------------------------------

    def _finish(self) -> None:
        self._hunt_running = False
        self._stop_event = None
        self.query_one("#start", Button).disabled = False
        self.query_one("#stop", Button).disabled = True

    def _reset_live(self) -> None:
        self._source_counts = {}
        self._funnel = Stat(kind="funnel")
        self._finding_count = 0
        self._confirmed_count = 0
        self._findings = []
        self.query_one("#findings", DataTable).clear()
        self.query_one("#log", RichLog).clear()
        self.query_one("#detail", Static).update("Select a finding to see its evidence.")
        self._render_funnel()
        self._render_sources_live()
        self._render_stats()

    def _set_status(self, text: str, *, error: bool = False) -> None:
        style = "bold red" if error else "bold"
        self.query_one("#status", Static).update(f"[{style}]{text}[/{style}]")

    def _render_sources_live(self) -> None:
        if not self._source_counts:
            body = "sources: (waiting)"
        else:
            parts = [f"{k}={v}" for k, v in sorted(self._source_counts.items())]
            body = "sources: " + "  ".join(parts)
        self.query_one("#sources_live", Static).update(body)

    def _render_funnel(self) -> None:
        f = self._funnel
        self.query_one("#funnel", Static).update(
            f"funnel: discovered {f.discovered} → candidates {f.candidates} "
            f"→ scanning {f.scanning}"
        )

    def _render_stats(self) -> None:
        elapsed = (time.monotonic() - self._start_time) if self._start_time else 0.0
        scanned = self._funnel.scanning
        rate = (scanned / elapsed) if elapsed > 0 else 0.0
        self.query_one("#stats", Static).update(
            f"elapsed {elapsed:5.1f}s · {scanned} scanned "
            f"({rate:4.1f}/s) · {self._finding_count} findings "
            f"({self._confirmed_count} confirmed)"
        )

    def _tick(self) -> None:
        if self._hunt_running:
            self._render_stats()

    def _show_detail(self, f: Finding) -> None:
        from .report.bundle import bundle_dirname

        lines = [
            f"[bold]{f.severity.label}[/bold] {f.confidence_tier.name}  {f.target}",
            f"param: {f.param or '-'}   surface: {f.surface or '-'}",
            f"payload: {f.payload}",
        ]
        if f.impact is not None:
            lines.append(f"impact: {f.impact.headline}")
        if f.chain:
            hops = " → ".join(f"{h.status} {h.url}" for h in f.chain)
            lines.append(f"chain: {hops}")
        if f.confirmed and self.last_config is not None:
            poc = self.last_config.out / "findings" / bundle_dirname(f) / "poc.md"
            lines.append(f"poc: {poc}")
        self.query_one("#detail", Static).update("\n".join(lines))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        index = event.cursor_row
        if 0 <= index < len(self._findings):
            self._show_detail(self._findings[index])


def run_tui() -> None:
    """Launch the interactive TUI (blocking)."""
    RedirectibleTUI().run()
