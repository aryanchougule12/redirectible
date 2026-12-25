"""Command-line entry point for redirectible.

Subcommands:

* ``scan <url>``   -- discover params, probe, climb the ladder, write a report.
* ``verify``       -- run one payload against one param and print its tier.
* ``canary serve`` -- run the out-of-band canary sink as a real HTTP server.
* ``lab serve``    -- run the ground-truth vulnerable lab as a real server.
* ``bench``        -- (Step 6) score the engine against the lab manifest.
* ``academy``      -- scan the Open Redirect Academy lab, export an evaluator scorecard.
* ``payload-packs`` -- list versioned, evidence-linked mutation packs.
* ``tui``          -- live interactive terminal UI over the streaming pipeline.
* ``web``          -- local browser dashboard with live findings over a socket.
* ``version``      -- print the installed version.

Every active request is scope-gated (see :mod:`redirectible.engine.scope`) and
the first active scan on a machine must acknowledge authorized use.
"""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    import httpx
    from rich.console import Console

    from .differential.origin import Origin
    from .discovery.synth import FuzzConfig
    from .discovery.url_source import UrlSource
    from .engine.finding import Finding
    from .engine.hunt import HuntResult
    from .engine.probe import Fetcher
    from .engine.scanner import Scanner
    from .engine.scope import Scope, ScopedFetcher, ScopeView

app = typer.Typer(
    name="redirectible",
    help="Parser-differential open redirect detection framework.",
)


@app.callback(invoke_without_command=True)
def _default(
    ctx: typer.Context,
    port: Annotated[int, typer.Option("--port", help="Port to listen on (127.0.0.1).")] = 8090,
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the dashboard in a browser.")
    ] = True,
) -> None:
    """Run the local web dashboard. With a subcommand, dispatch to it instead.

    So bare ``redirectible`` starts the dashboard and opens a browser, while
    ``redirectible hunt ...`` (and every other subcommand), ``--help`` and
    ``version`` keep working unchanged.
    """
    if ctx.invoked_subcommand is not None:
        return
    from .web import run_web

    run_web(port, open_browser=open_browser)

_DEFAULT_RATE = 5.0
_DEFAULT_CONCURRENCY = 8
_DEFAULT_MAX_CANDIDATES = 25
_DEFAULT_FUZZ_MAX = 2000
_DEFAULT_FUZZ_ENDPOINTS = 400

_FUZZ_HELP = (
    "Active fuzz: also inject redirect params the target was NOT observed to "
    "use. Noisier, and findings are labelled injected. Authorized, in-scope "
    "use only."
)


def _build_fuzz(
    enabled: bool, params_csv: str | None, max_synth: int, max_endpoints: int
) -> FuzzConfig:
    """Build a :class:`FuzzConfig` from the CLI flags (default param set if unset)."""
    from .discovery.param_wordlist import SYNTH_PARAMS
    from .discovery.synth import FuzzConfig

    if params_csv is None:
        names: tuple[str, ...] = SYNTH_PARAMS
    else:
        names = tuple(p.strip() for p in params_csv.split(",") if p.strip())
    return FuzzConfig(
        enabled=enabled,
        synth_params=names,
        max_synth_candidates=max_synth,
        max_endpoints=max_endpoints,
    )


# --- test seams: construction of the real network fetchers ------------------
# Tests override these to drive the CLI against the in-process lab/sink.


async def build_target_fetcher(url: str, stack: AsyncExitStack) -> Fetcher:
    """Build the raw (unscoped) fetcher for the target. Overridden in tests."""
    import httpx

    from .engine.probe import HttpxFetcher

    client = await stack.enter_async_context(
        httpx.AsyncClient(follow_redirects=False, timeout=15.0)
    )
    return HttpxFetcher(client)


async def build_canary(
    canary: str, stack: AsyncExitStack
) -> tuple[Fetcher | None, str, str]:
    """Return (canary fetcher, canary host, canary base URL) for ``--canary``."""
    from urllib.parse import urlsplit

    from .canary.sink import create_sink_app
    from .engine.probe import AsgiFetcher, HttpxFetcher
    from .lab.manifest import CANARY_HOST

    if canary == "local":
        return AsgiFetcher(create_sink_app(), "canary"), CANARY_HOST, "http://canary"

    import httpx

    parts = urlsplit(canary)
    host = parts.hostname
    if not host:
        raise typer.BadParameter(f"--canary {canary!r} is not 'local' or a URL")
    client = await stack.enter_async_context(
        httpx.AsyncClient(follow_redirects=False, timeout=15.0)
    )
    base = f"{parts.scheme or 'https'}://{parts.netloc}"
    return HttpxFetcher(client), host, base


async def build_passive_client(stack: AsyncExitStack) -> httpx.AsyncClient:
    """Build the HTTP client passive archive sources share. Overridden in tests."""
    import httpx as _httpx

    return await stack.enter_async_context(
        _httpx.AsyncClient(follow_redirects=True, timeout=20.0)
    )


# --- shared helpers ---------------------------------------------------------


def _load_scope(
    url: str,
    scope_file: Path | None,
    *,
    exact_host: bool = False,
    include_subdomains: bool = False,
) -> Scope:
    from .engine.scope import Scope

    if scope_file is not None:
        return Scope.from_file(scope_file)
    return Scope.resolve(
        url, exact_host=exact_host, include_subdomains=include_subdomains
    )


def _scoped(
    raw: Fetcher, scope: ScopeView, *, rate: float, concurrency: int
) -> ScopedFetcher:
    from .engine.probe import ProbeConfig, ProbeScheduler
    from .engine.scope import ScopedFetcher

    interval = (1.0 / rate) if rate > 0 else 0.0
    sched = ProbeScheduler(
        raw, ProbeConfig(concurrency=concurrency, per_host_interval=interval)
    )
    return ScopedFetcher(sched, scope)


def _scoped_shared_limit(
    raw: Fetcher, scope: ScopeView, *, rate: float, concurrency: int
) -> ScopedFetcher:
    """A scope-locked fetcher whose rate is one shared per-host token bucket.

    For the streaming pipeline, where discovery and scanning run at once and must
    share one budget per host: the scheduler keeps retry and a concurrency cap
    but its own per-host interval is switched off, and a single
    :class:`HostRateLimiter` (wrapped once here) governs every fetch instead.
    """
    from .engine.concurrency import HostRateLimiter, RateLimitedFetcher
    from .engine.probe import ProbeConfig, ProbeScheduler
    from .engine.scope import ScopedFetcher

    sched = ProbeScheduler(
        raw, ProbeConfig(concurrency=concurrency, per_host_interval=0.0)
    )
    limiter = HostRateLimiter(rate, burst=max(rate, 1.0))
    return ScopedFetcher(RateLimitedFetcher(sched, limiter), scope)


async def _run_hunt_stream(
    *,
    scope: Scope,
    sources: list[UrlSource],
    scanner: Scanner,
    trusted_base: Origin,
    scoped: ScopedFetcher,
    max_candidates: int,
    workers: int,
    queue_size: int,
    out: Path,
    progress: Callable[[str], None],
    console: Console,
    fuzz: FuzzConfig | None = None,
) -> HuntResult:
    """Drive the streaming pipeline with a live reporter and SIGINT drain.

    Findings print as they land, and each confirmed one's evidence bundle is
    written the instant it confirms, so a Ctrl-C leaves valid partial results.
    """
    import signal

    from .engine.pipeline import run_hunt_stream
    from .report import write_finding_bundle

    shutdown = asyncio.Event()
    loop = asyncio.get_running_loop()
    installed = False
    try:
        loop.add_signal_handler(signal.SIGINT, shutdown.set)
        installed = True
    except (NotImplementedError, RuntimeError):
        # No Unix signal support (e.g. Windows, or not the main thread).
        installed = False

    findings_root = out / "findings"

    def on_finding(f: Finding) -> None:
        mark = "confirmed" if f.confirmed else f"tier {f.confidence_tier.name}"
        console.print(
            f"[bold]+[/bold] {f.severity.label} {f.target} "
            f"({f.param or '-'}) — {mark}"
        )
        if f.confirmed:
            write_finding_bundle(f, findings_root)

    try:
        return await run_hunt_stream(
            scope=scope,
            sources=sources,
            scanner=scanner,
            trusted_base=trusted_base,
            scoped=scoped,
            workers=workers,
            queue_size=queue_size,
            max_candidates=max_candidates,
            fuzz=fuzz,
            progress=progress,
            on_finding=on_finding,
            shutdown=shutdown,
        )
    finally:
        if installed:
            loop.remove_signal_handler(signal.SIGINT)


def _ensure_authorized(authorized: bool, target_host: str) -> None:
    from .engine.scope import authorization_recorded, record_authorization

    if authorization_recorded():
        return
    if authorized:
        record_authorization()
        return
    typer.echo(
        "redirectible sends live requests to the target. Only scan systems you "
        "are authorized to test (your own, a lab, or an in-scope BBP/VDP target)."
    )
    if not typer.confirm(f"Confirm you are authorized to actively test {target_host}?"):
        typer.echo("Aborted: authorization not confirmed.")
        raise typer.Exit(3)
    record_authorization()


def _resolve_params(
    url: str,
    params: list[str] | None,
    *,
    include_unscored: bool,
    max_candidates: int,
) -> list[str | None]:
    if params:
        return list(params)
    from .discovery import Priority, discover

    out: list[str | None] = []
    for cand in discover(url):
        scored = cand.present or cand.priority in (Priority.AUTH, Priority.URL_VALUED)
        if not scored and not include_unscored:
            continue
        out.append(cand.name)
        if len(out) >= max_candidates:
            break
    return out


# --- scan -------------------------------------------------------------------


async def _run_scan(
    url: str,
    params: list[str] | None,
    *,
    scope_file: Path | None,
    rate: float,
    concurrency: int,
    canary: str,
    browser: bool,
    include_unscored: bool,
    max_candidates: int,
    trusted_base_url: str | None,
    out: Path,
    exact_host: bool = False,
    include_subdomains: bool = False,
    fuzz: FuzzConfig | None = None,
    payload_packs: list[str] | None = None,
    max_pack_candidates: int = 25,
) -> tuple[list[Finding], ScopedFetcher]:
    from urllib.parse import urlsplit

    from .differential.origin import Origin
    from .discovery.synth import endpoint_synth_candidates
    from .engine.scanner import Scanner, ScanTarget
    from .engine.scope import ScopeViolation
    from .report import render_summary, write_report

    scope = _load_scope(
        url, scope_file,
        exact_host=exact_host,
        include_subdomains=include_subdomains,
    )
    typer.echo(f"Scope: {scope.describe()}")
    if not scope.allows(url):
        typer.echo(
            f"Refused: target host {urlsplit(url).hostname!r} is out of scope "
            f"({scope.describe()}). No request sent."
        )
        raise typer.Exit(2)

    from .mutators.packs import validate_payload_pack_selection

    try:
        validate_payload_pack_selection(
            tuple(payload_packs or ()), browser_enabled=browser
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    _ensure_authorized(_authorized_flag.get(), urlsplit(url).hostname or url)

    param_list = _resolve_params(
        url, params, include_unscored=include_unscored, max_candidates=max_candidates
    )
    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        raise typer.BadParameter(f"{url!r} is not an absolute http(s) URL")
    # The origin the target's validator treats as trusted. Defaults to the
    # target's own origin; override when the app allowlists a different
    # canonical domain (common for SSO/login hosts and the ground-truth lab).
    if trusted_base_url:
        tb = urlsplit(trusted_base_url)
        if not tb.scheme or not tb.hostname:
            raise typer.BadParameter(f"--trusted-base {trusted_base_url!r} is not a URL")
        trusted_base = Origin(tb.scheme, tb.hostname, tb.port)
    else:
        trusted_base = Origin(parts.scheme, parts.hostname, parts.port)

    async with AsyncExitStack() as stack:
        raw = await build_target_fetcher(url, stack)
        scoped = _scoped(raw, scope, rate=rate, concurrency=concurrency)
        canary_fetcher, canary_host, canary_base = await build_canary(canary, stack)

        check = None
        if browser:
            from .engine.browser_verify import browser_check

            check = browser_check

        scanner = Scanner(
            lab_fetcher=scoped,
            canary_host=canary_host,
            canary_fetcher=canary_fetcher,
            canary_base=canary_base,
            browser_check=check,
            payload_packs=tuple(payload_packs or ()),
            max_pack_candidates=max_pack_candidates,
        )
        targets = [ScanTarget(url, p, trusted_base) for p in param_list]
        if fuzz is not None and fuzz.enabled:
            observed = [p for p in param_list if p is not None]
            synth = endpoint_synth_candidates(url, fuzz, skip_params=observed)
            synth = synth[: max(fuzz.max_synth_candidates, 0)]
            targets.extend(
                ScanTarget(c.url, c.param, trusted_base, synthetic=True) for c in synth
            )
        try:
            findings = await scanner.scan(targets)
        except ScopeViolation as exc:  # a chain hop tried to leave scope
            typer.echo(f"Refused mid-scan: {exc}")
            raise typer.Exit(2) from exc

    write_report(findings, out)
    render_summary(findings)
    return findings, scoped


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Absolute http(s) URL to scan.")],
    param: Annotated[
        list[str] | None,
        typer.Option("--param", "-p", help="Param to test (repeatable); default: discovery."),
    ] = None,
    scope: Annotated[
        Path | None,
        typer.Option("--scope", help="Scope file (one host per line; *.domain allowed)."),
    ] = None,
    exact_host: Annotated[
        bool,
        typer.Option("--exact-host", help="Lock to exactly this host; do not include subdomains."),
    ] = False,
    include_subdomains: Annotated[
        bool,
        typer.Option(
            "--include-subdomains",
            help="Explicitly include the target host's subdomains.",
        ),
    ] = False,
    rate: Annotated[
        float, typer.Option("--rate", help="Max requests/second per host.")
    ] = _DEFAULT_RATE,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help="Concurrent in-flight requests.")
    ] = _DEFAULT_CONCURRENCY,
    out: Annotated[
        Path, typer.Option("--out", help="Output report directory.")
    ] = Path("redirectible-report"),
    canary: Annotated[
        str, typer.Option("--canary", help="'local' (in-process sink) or a canary base URL.")
    ] = "local",
    browser: Annotated[
        bool, typer.Option("--browser/--no-browser", help="Attach the L3 browser check.")
    ] = False,
    include_unscored: Annotated[
        bool, typer.Option("--include-unscored", help="Also probe speculative wordlist params.")
    ] = False,
    max_candidates: Annotated[
        int, typer.Option("--max-candidates", help="Cap discovered params.")
    ] = _DEFAULT_MAX_CANDIDATES,
    trusted_base: Annotated[
        str | None,
        typer.Option("--trusted-base", help="Origin the validator trusts; default: target."),
    ] = None,
    authorized: Annotated[
        bool, typer.Option("--authorized", help="Acknowledge authorized use (skips the prompt).")
    ] = False,
    fuzz: Annotated[
        bool, typer.Option("--fuzz/--no-fuzz", help=_FUZZ_HELP)
    ] = False,
    fuzz_params: Annotated[
        str | None,
        typer.Option("--fuzz-params", help="Comma list of params to inject (default: built-in)."),
    ] = None,
    fuzz_max: Annotated[
        int, typer.Option("--fuzz-max", help="Cap synthetic candidates.")
    ] = _DEFAULT_FUZZ_MAX,
    fuzz_endpoints: Annotated[
        int, typer.Option("--fuzz-endpoints", help="Cap endpoints synthesized on.")
    ] = _DEFAULT_FUZZ_ENDPOINTS,
    payload_packs: Annotated[
        list[str] | None,
        typer.Option(
            "--payload-pack",
            help=(
                "Opt in to a versioned payload pack (repeatable); experimental "
                "packs are never default."
            ),
        ),
    ] = None,
    max_pack_candidates: Annotated[
        int,
        typer.Option(
            "--pack-max",
            min=1,
            help="Maximum generated candidates from selected packs per injection surface.",
        ),
    ] = 25,
) -> None:
    """Scan URL for parser-differential open redirects and write a report."""
    _authorized_flag.set(authorized)
    asyncio.run(
        _run_scan(
            url,
            param,
            scope_file=scope,
            rate=rate,
            concurrency=concurrency,
            canary=canary,
            browser=browser,
            include_unscored=include_unscored,
            max_candidates=max_candidates,
            trusted_base_url=trusted_base,
            out=out,
            exact_host=exact_host,
            include_subdomains=include_subdomains,
            fuzz=_build_fuzz(fuzz, fuzz_params, fuzz_max, fuzz_endpoints),
            payload_packs=payload_packs,
            max_pack_candidates=max_pack_candidates,
        )
    )
    typer.echo(f"\nReport written to {out}/")


# --- hunt -------------------------------------------------------------------

_ALL_SOURCES = ("w", "cc", "urlscan", "otx", "crawl", "sitemap", "js")
_PASSIVE_KEYS = frozenset({"w", "cc", "urlscan", "otx"})
_ACTIVE_KEYS = frozenset({"crawl", "sitemap", "js"})


def _select_sources(sources_csv: str | None, *, passive_only: bool) -> list[str]:
    if sources_csv:
        requested = [s.strip() for s in sources_csv.split(",") if s.strip()]
    else:
        requested = list(_ALL_SOURCES)
    unknown = [s for s in requested if s not in _PASSIVE_KEYS | _ACTIVE_KEYS]
    if unknown:
        raise typer.BadParameter(
            f"unknown source(s): {', '.join(unknown)}; choose from {', '.join(_ALL_SOURCES)}"
        )
    if passive_only:
        requested = [s for s in requested if s in _PASSIVE_KEYS]
    # Stable order, de-duplicated.
    return [k for k in _ALL_SOURCES if k in set(requested)]


def drop_passive_for_ip(keys: Sequence[str], host: str) -> tuple[list[str], bool]:
    """Drop passive source keys when *host* is an IP literal or loopback.

    Passive archives are keyed by registrable domain, so they only return noise
    for such targets. The active sources (crawl/sitemap/js) are kept untouched.
    Returns ``(kept_keys, skipped)`` where *skipped* is True iff any passive key
    was dropped, so the caller can emit the one-line notice.
    """
    from .engine.scope import is_ip_or_loopback

    if any(k in _PASSIVE_KEYS for k in keys) and is_ip_or_loopback(host):
        return [k for k in keys if k not in _PASSIVE_KEYS], True
    return list(keys), False


async def _run_hunt(
    target: str,
    *,
    exact_host: bool,
    include_subdomains: bool,
    passive_only: bool,
    sources_csv: str | None,
    max_depth: int | None,
    max_urls: int,
    max_page_bytes: int,
    max_links_per_page: int,
    render: bool,
    browser: bool,
    rate: float,
    concurrency: int,
    canary: str,
    scope_file: Path | None,
    max_candidates: int,
    out: Path,
    stream: bool,
    workers: int,
    queue_size: int,
    stdin: bool,
    targets_file: Path | None,
    fuzz: FuzzConfig | None = None,
    payload_packs: list[str] | None = None,
    max_pack_candidates: int = 25,
) -> HuntResult:
    from rich.console import Console

    from .differential.origin import Origin
    from .discovery.active import CrawlSource, JsMineSource, SitemapSource
    from .discovery.feed import StdinSource, TargetsFileSource
    from .discovery.passive import PASSIVE_SOURCES
    from .engine.hunt import run_hunt
    from .engine.scanner import Scanner
    from .engine.scope import Scope, ScopeViolation, target_host
    from .report import render_recon, render_summary, write_report

    if targets_file is not None and not targets_file.exists():
        raise typer.BadParameter(f"--targets-file {targets_file} does not exist")

    # A --max-depth of 0 means "no hop ceiling": translate it to None, which the
    # crawler reads as unbounded. Any positive value is kept as-is.
    effective_depth = None if max_depth == 0 else max_depth

    if scope_file is not None:
        scope = Scope.from_file(scope_file)
    else:
        scope = Scope.resolve(
            target, exact_host=exact_host, include_subdomains=include_subdomains
        )

    host = target_host(target)
    if not host or not scope.allows_host(host):
        typer.echo(
            f"Refused: target host {host!r} is out of scope ({scope.describe()})."
        )
        raise typer.Exit(2)

    from .mutators.packs import validate_payload_pack_selection

    try:
        validate_payload_pack_selection(
            tuple(payload_packs or ()), browser_enabled=browser
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    start = target if "://" in target else f"https://{target}"
    _ensure_authorized(_authorized_flag.get(), host)

    # A feed (stdin / targets file) supplies URLs someone already gathered. When
    # a feed is given and no discovery sources were explicitly requested, the
    # feed replaces discovery (you piped URLs in -- don't also go crawl); pass
    # --sources alongside a feed to run both.
    has_feed = stdin or targets_file is not None
    if has_feed and sources_csv is None:
        enabled: list[str] = []
    else:
        enabled = _select_sources(sources_csv, passive_only=passive_only)
    trusted_base = Origin("https", host)

    async with AsyncExitStack() as stack:
        raw = await build_target_fetcher(start, stack)
        scoped = (
            _scoped_shared_limit(raw, scope, rate=rate, concurrency=concurrency)
            if stream
            else _scoped(raw, scope, rate=rate, concurrency=concurrency)
        )
        canary_fetcher, canary_host, canary_base = await build_canary(canary, stack)
        browser_check_fn = None
        if browser:
            from .engine.browser_verify import browser_check

            browser_check_fn = browser_check
        scanner = Scanner(
            lab_fetcher=scoped,
            canary_host=canary_host,
            canary_fetcher=canary_fetcher,
            canary_base=canary_base,
            browser_check=browser_check_fn,
            payload_packs=tuple(payload_packs or ()),
            max_pack_candidates=max_pack_candidates,
        )

        sources: list[UrlSource] = []
        crawl_sources: list[CrawlSource] = []
        enabled, skipped_passive_for_ip = drop_passive_for_ip(enabled, host)
        passive_enabled = [k for k in enabled if k in _PASSIVE_KEYS]
        if passive_enabled:
            client = await build_passive_client(stack)
            sources.extend(PASSIVE_SOURCES[k](client) for k in passive_enabled)
        for key in (k for k in enabled if k in _ACTIVE_KEYS):
            if key == "crawl":
                crawl = CrawlSource(
                    scoped,
                    max_urls=max_urls,
                    max_depth=effective_depth,
                    concurrency=concurrency,
                    start_url=start,
                    render=render,
                    max_response_bytes=max_page_bytes,
                    max_links_per_page=max_links_per_page,
                )
                crawl_sources.append(crawl)
                sources.append(crawl)
            elif key == "sitemap":
                sources.append(
                    SitemapSource(
                        scoped,
                        max_urls=max_urls,
                        start_url=start,
                        concurrency=concurrency,
                    )
                )
            elif key == "js":
                sources.append(
                    JsMineSource(scoped, start_url=start, concurrency=concurrency)
                )
        if stdin:
            sources.append(StdinSource())
        if targets_file is not None:
            sources.append(TargetsFileSource(targets_file))

        con = Console()

        def progress(message: str) -> None:
            con.print(f"[dim]·[/dim] {message}")

        progress(f"scope: {scope.describe()}")
        if skipped_passive_for_ip:
            progress("passive sources skipped for IP/loopback target")

        try:
            if stream:
                result = await _run_hunt_stream(
                    scope=scope,
                    sources=sources,
                    scanner=scanner,
                    trusted_base=trusted_base,
                    scoped=scoped,
                    max_candidates=max_candidates,
                    workers=workers,
                    queue_size=queue_size,
                    out=out,
                    progress=progress,
                    console=con,
                    fuzz=fuzz,
                )
            else:
                result = await run_hunt(
                    scope=scope,
                    sources=sources,
                    scanner=scanner,
                    trusted_base=trusted_base,
                    scoped=scoped,
                    max_candidates=max_candidates,
                    fuzz=fuzz,
                    progress=progress,
                )
        except ScopeViolation as exc:  # a discovery/scan step tried to leave scope
            typer.echo(f"Refused mid-hunt: {exc}")
            raise typer.Exit(2) from exc

        if any(c.render_degraded for c in crawl_sources):
            progress(
                "headless render unavailable — static crawl only; "
                "install Playwright for JS sites"
            )

    write_report(list(result.findings), out)
    render_recon(result.recon)
    render_summary(list(result.findings))
    return result


@app.command()
def hunt(
    target: Annotated[
        str, typer.Argument(help="Domain or subdomain to hunt (e.g. example.com).")
    ],
    exact_host: Annotated[
        bool,
        typer.Option("--exact-host", help="Lock to exactly this host; do not include subdomains."),
    ] = False,
    include_subdomains: Annotated[
        bool,
        typer.Option(
            "--include-subdomains",
            help="Explicitly include the target host's subdomains (default: exact host only).",
        ),
    ] = False,
    passive_only: Annotated[
        bool, typer.Option("--passive-only", help="Only passive archive sources.")
    ] = False,
    sources: Annotated[
        str | None,
        typer.Option("--sources", help="Comma list: w,cc,urlscan,otx,crawl,sitemap,js."),
    ] = None,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", help="Crawl hop ceiling (default 10; 0 = unbounded)."),
    ] = 10,
    max_urls: Annotated[
        int, typer.Option("--max-urls", help="Cap URLs per active source.")
    ] = 20000,
    max_page_bytes: Annotated[
        int,
        typer.Option(
            "--max-page-bytes",
            min=1,
            help="Maximum response body size parsed by the crawler.",
        ),
    ] = 2_000_000,
    max_links_per_page: Annotated[
        int,
        typer.Option(
            "--max-links-per-page",
            min=1,
            help="Maximum navigation links extracted per page.",
        ),
    ] = 1000,
    render: Annotated[
        bool,
        typer.Option("--render", help="Headless-render pages to find JS-injected links."),
    ] = False,
    browser: Annotated[
        bool,
        typer.Option("--browser/--no-browser", help="Verify redirect navigation in Chromium."),
    ] = False,
    rate: Annotated[
        float, typer.Option("--rate", help="Max requests/second per host.")
    ] = _DEFAULT_RATE,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help="Concurrent in-flight requests.")
    ] = _DEFAULT_CONCURRENCY,
    canary: Annotated[
        str, typer.Option("--canary", help="'local' (in-process sink) or a canary base URL.")
    ] = "local",
    scope: Annotated[
        Path | None,
        typer.Option("--scope", help="Scope file override (one host per line)."),
    ] = None,
    max_candidates: Annotated[
        int, typer.Option("--max-candidates", help="Cap candidates handed to the scanner.")
    ] = 200,
    stream: Annotated[
        bool,
        typer.Option(
            "--stream",
            help="Stream discovery->filter->scan concurrently (findings appear live).",
        ),
    ] = False,
    workers: Annotated[
        int, typer.Option("--workers", help="Scanner pool size (streaming mode).")
    ] = 4,
    queue_size: Annotated[
        int,
        typer.Option("--queue-size", help="Bounded queue size between stages (backpressure)."),
    ] = 64,
    stdin: Annotated[
        bool,
        typer.Option("--stdin", help="Read URLs from stdin (e.g. gau target.com | ...)."),
    ] = False,
    targets_file: Annotated[
        Path | None,
        typer.Option("--targets-file", help="Read URLs from a file, one per line."),
    ] = None,
    out: Annotated[
        Path, typer.Option("--out", help="Output report directory.")
    ] = Path("redirectible-report"),
    authorized: Annotated[
        bool, typer.Option("--authorized", help="Acknowledge authorized use (skips the prompt).")
    ] = False,
    fuzz: Annotated[
        bool, typer.Option("--fuzz/--no-fuzz", help=_FUZZ_HELP)
    ] = False,
    fuzz_params: Annotated[
        str | None,
        typer.Option("--fuzz-params", help="Comma list of params to inject (default: built-in)."),
    ] = None,
    fuzz_max: Annotated[
        int, typer.Option("--fuzz-max", help="Cap synthetic candidates.")
    ] = _DEFAULT_FUZZ_MAX,
    fuzz_endpoints: Annotated[
        int, typer.Option("--fuzz-endpoints", help="Cap endpoints synthesized on.")
    ] = _DEFAULT_FUZZ_ENDPOINTS,
    payload_packs: Annotated[
        list[str] | None,
        typer.Option(
            "--payload-pack",
            help=(
                "Opt in to a versioned payload pack (repeatable); experimental "
                "packs are never default."
            ),
        ),
    ] = None,
    max_pack_candidates: Annotated[
        int,
        typer.Option(
            "--pack-max",
            min=1,
            help="Maximum generated candidates from selected packs per injection surface.",
        ),
    ] = 25,
) -> None:
    """Discover a host's URLs, filter to redirect candidates, and scan them.

    Batch by default; ``--stream`` runs every stage at once through bounded
    queues, so findings stream out live while discovery is still going. Both
    find the same confirmed findings.

    ``--stdin`` / ``--targets-file`` feed in URLs you already gathered (gau,
    waybackurls, katana, a saved list) instead of discovering them; the scope
    gate still drops any off-scope line. Given either, discovery is off unless
    you also pass ``--sources``.
    """
    _authorized_flag.set(authorized)
    asyncio.run(
        _run_hunt(
            target,
            exact_host=exact_host,
            include_subdomains=include_subdomains,
            passive_only=passive_only,
            sources_csv=sources,
            max_depth=max_depth,
            max_urls=max_urls,
            max_page_bytes=max_page_bytes,
            max_links_per_page=max_links_per_page,
            render=render,
            browser=browser,
            rate=rate,
            concurrency=concurrency,
            canary=canary,
            scope_file=scope,
            max_candidates=max_candidates,
            out=out,
            stream=stream,
            workers=workers,
            queue_size=queue_size,
            stdin=stdin,
            targets_file=targets_file,
            fuzz=_build_fuzz(fuzz, fuzz_params, fuzz_max, fuzz_endpoints),
            payload_packs=payload_packs,
            max_pack_candidates=max_pack_candidates,
        )
    )
    typer.echo(f"\nReport written to {out}/")


# --- verify -----------------------------------------------------------------


async def _run_verify(url: str, param: str | None, payload: str) -> str:
    from .canary.sink import mint_nonce
    from .engine.scope import Scope
    from .engine.verify import verify

    scope = Scope.from_target(url)
    async with AsyncExitStack() as stack:
        raw = await build_target_fetcher(url, stack)
        scoped = _scoped(raw, scope, rate=_DEFAULT_RATE, concurrency=1)
        canary_fetcher, canary_host, canary_base = await build_canary("local", stack)
        result = await verify(
            scoped,
            url,
            param,
            payload,
            canary_host,
            canary_fetcher=canary_fetcher,
            canary_nonce=mint_nonce(),
            canary_base=canary_base,
        )
    return result.tier.name


@app.command()
def verify(
    url: Annotated[str, typer.Argument(help="Absolute http(s) URL.")],
    param: Annotated[str, typer.Option("--param", "-p", help="Parameter to test.")],
    payload: Annotated[str, typer.Option("--payload", help="Payload value to send.")],
) -> None:
    """Run one payload against one parameter and print the confidence tier."""
    tier = asyncio.run(_run_verify(url, param, payload))
    typer.echo(tier)


# --- servers ----------------------------------------------------------------

canary_app = typer.Typer(help="Out-of-band canary sink.")
lab_app = typer.Typer(help="Ground-truth vulnerable lab.")
app.add_typer(canary_app, name="canary")
app.add_typer(lab_app, name="lab")


@canary_app.command("serve")
def canary_serve(
    port: Annotated[int, typer.Option("--port", help="Port to listen on.")] = 8099,
    host: Annotated[str, typer.Option("--host", help="Address to bind.")] = "127.0.0.1",
) -> None:
    """Serve the canary sink (records out-of-band hits by nonce)."""
    import uvicorn

    from .canary.sink import create_sink_app

    uvicorn.run(create_sink_app(), host=host, port=port, log_level="warning")


@lab_app.command("serve")
def lab_serve(
    port: Annotated[int, typer.Option("--port", help="Port to listen on.")] = 8080,
    host: Annotated[str, typer.Option("--host", help="Address to bind.")] = "127.0.0.1",
) -> None:
    """Serve the ground-truth vulnerable lab (for local testing only)."""
    import uvicorn

    from .lab.app import create_app

    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command()
def bench(
    out: Annotated[
        Path, typer.Option("--out", help="Directory for results.json + summary.md.")
    ] = Path("benchmark/results"),
    min_recall: Annotated[
        float, typer.Option("--min-recall", help="Fail if recall drops below this.")
    ] = 0.0,
    max_fp: Annotated[
        int, typer.Option("--max-fp", help="Fail if false positives exceed this.")
    ] = 0,
    fuzz: Annotated[
        bool,
        typer.Option(
            "--fuzz/--no-fuzz",
            help="Also run the active-fuzz benchmark: assert every fuzz-only "
            "vulnerable endpoint is confirmed and zero findings on safe decoys.",
        ),
    ] = False,
) -> None:
    """Score the engine against the ground-truth lab; write results and a table.

    With --min-recall / --max-fp this is the CI regression gate: it exits
    non-zero if recall drops or any false positive (or any finding on a safe
    endpoint) appears. --fuzz adds the active-fuzz gate on the fuzz-only
    endpoints (which never affect the default recall/FP numbers above).
    """
    from .benchmark import result_to_markdown, run_benchmark, write_results

    result = asyncio.run(run_benchmark())
    write_results(result, out)
    typer.echo(result_to_markdown(result))

    failures: list[str] = []
    if result.recall < min_recall:
        failures.append(f"recall {result.recall:.3f} < min {min_recall:.3f}")
    if result.false_positives > max_fp:
        failures.append(f"false positives {result.false_positives} > max {max_fp}")
    if result.safe_findings_any_tier > 0:
        failures.append(f"{result.safe_findings_any_tier} finding(s) on safe endpoints")

    if fuzz:
        from .benchmark import run_fuzz_benchmark

        fz = asyncio.run(run_fuzz_benchmark())
        typer.echo(
            f"Active-fuzz: {fz.vuln_confirmed}/{fz.vuln_total} fuzz-only vulns "
            f"confirmed, {fz.false_positives} FP and {fz.safe_findings_any_tier} "
            f"finding(s) on {fz.safe_total} safe decoys "
            f"({fz.synth_candidates} synthetic candidates scanned)."
        )
        if fz.vuln_confirmed < fz.vuln_total:
            failures.append(
                f"fuzz recall {fz.vuln_confirmed}/{fz.vuln_total}: active-fuzz "
                "missed a fuzz-only vulnerable endpoint"
            )
        if fz.false_positives > 0:
            failures.append(f"{fz.false_positives} fuzz FP on a safe decoy")
        if fz.safe_findings_any_tier > 0:
            failures.append(f"{fz.safe_findings_any_tier} fuzz finding(s) on safe decoys")

    if failures:
        typer.echo("REGRESSION: " + "; ".join(failures))
        raise typer.Exit(1)
    typer.echo(f"Results written to {out}/")


@app.command()
def academy(
    out: Annotated[
        Path, typer.Option("--out", help="Write the evaluator JSON scorecard here.")
    ] = Path("academy-run.json"),
    browser: Annotated[
        bool,
        typer.Option(
            "--browser/--no-browser",
            help="Confirm client-side (browser-required) cases in a real browser.",
        ),
    ] = False,
    origin: Annotated[
        list[str] | None,
        typer.Option(
            "--origin",
            help="Override a service origin, e.g. --origin portal=http://localhost:8181 "
            "(repeatable). Services: portal, idp, attacker, internal, node, java, "
            "aspnet, spring.",
        ),
    ] = None,
    only: Annotated[
        list[str] | None,
        typer.Option("--only", help="Scan only these case_ids (repeatable)."),
    ] = None,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help="Concurrent cases.")
    ] = _DEFAULT_CONCURRENCY,
    run_id: Annotated[
        str, typer.Option("--run-id", help="Identifier stored in the scorecard.")
    ] = "redirectible",
    min_recall: Annotated[
        float,
        typer.Option(
            "--min-recall",
            help="Exit non-zero if applicable-vulnerable recall drops below this "
            "(CI gate). Applicable excludes browser-required cases unless --browser.",
        ),
    ] = 0.0,
    max_fp: Annotated[
        int,
        typer.Option("--max-fp", help="Exit non-zero if confirmed safe controls exceed this."),
    ] = 2**31,
) -> None:
    """Scan the Open Redirect Academy lab and export an evaluator scorecard.

    Drives the real scan engine against every catalogued Academy route (the
    attacker sink is the engine's canary), classifies each case only from what
    the engine confirms, and writes the Academy evaluator's JSON interchange
    file. Feed the output to ``redirect-academy evaluate <file>`` (add
    ``--browser`` there too when you pass ``--browser`` here). HTTP-only by
    default; ``--browser`` also confirms the client-side cases via Chromium.
    """
    import json

    from .academy import AcademyRunConfig, export_payload, run_academy

    overrides: dict[str, str] = {}
    for item in origin or []:
        if "=" not in item:
            typer.echo(f"invalid --origin {item!r}; expected service=url")
            raise typer.Exit(2)
        service, url = item.split("=", 1)
        overrides[service.strip()] = url.strip()

    cfg = AcademyRunConfig(
        service_origins=overrides,
        browser_enabled=browser,
        concurrency=concurrency,
        only=tuple(only) if only else None,
    )
    results = asyncio.run(run_academy(cfg))
    payload = export_payload(results, run_id=run_id, browser_enabled=browser)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    confirmed = sum(r.classification == "confirmed" for r in results)
    candidate = sum(r.classification == "candidate" for r in results)
    vuln = [r for r in results if r.expected == "vulnerable"]
    safe = [r for r in results if r.expected == "safe"]
    vuln_confirmed = sum(r.classification == "confirmed" for r in vuln)
    safe_confirmed = [r.case_id for r in safe if r.classification == "confirmed"]
    errors = [r for r in results if r.error]

    typer.echo(
        f"Academy {'browser' if browser else 'http-only'} run: "
        f"{confirmed} confirmed, {candidate} candidate across {len(results)} cases."
    )
    typer.echo(
        f"  Local sanity (vs catalogue labels): {vuln_confirmed}/{len(vuln)} "
        f"vulnerable confirmed; {len(safe_confirmed)} safe confirmed."
    )
    if safe_confirmed:
        typer.echo("  FALSE POSITIVES: " + ", ".join(safe_confirmed))
    if errors:
        typer.echo(f"  {len(errors)} case(s) errored: "
                   + ", ".join(f"{r.case_id}" for r in errors[:10]))
    typer.echo(f"Scorecard written to {out}")
    typer.echo(
        "Score it: redirect-academy evaluate "
        f"{out}{' --browser-enabled' if browser else ''}"
    )

    # Optional CI gate. Applicable-vulnerable excludes the browser-required
    # cases unless a browser profile was run (they cannot confirm over HTTP).
    applicable = [r for r in vuln if browser or not r.browser_required]
    applicable_confirmed = sum(r.classification == "confirmed" for r in applicable)
    recall = applicable_confirmed / len(applicable) if applicable else 1.0
    failures: list[str] = []
    if recall < min_recall:
        failures.append(
            f"recall {applicable_confirmed}/{len(applicable)}={recall:.3f} < "
            f"min {min_recall:.3f}"
        )
    if len(safe_confirmed) > max_fp:
        failures.append(f"false positives {len(safe_confirmed)} > max {max_fp}")
    if errors:
        failures.append(f"{len(errors)} case(s) errored")
    if failures:
        typer.echo("ACADEMY GATE FAILED: " + "; ".join(failures))
        raise typer.Exit(1)


@app.command()
def tui() -> None:
    """Launch the live interactive TUI (source toggles, URL cap, streaming findings).

    A front-end over the streaming pipeline: pick sources, set the URL cap and
    rate, tick the authorization box, and watch discovery counts, the candidate
    funnel, and confirmed findings fill in live. Stop drains gracefully.
    """
    from .tui import run_tui

    run_tui()


@app.command()
def web(
    port: Annotated[int, typer.Option("--port", help="Port to listen on (127.0.0.1).")] = 8090,
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the dashboard in a browser.")
    ] = True,
) -> None:
    """Launch the local web dashboard with live findings over a WebSocket.

    A browser front-end over the streaming pipeline, served on 127.0.0.1 only:
    open http://127.0.0.1:<port>/, pick sources, tick the authorization box, and
    watch discovery counts, the candidate funnel, and confirmed findings stream
    into the table live over a WebSocket. Stop drains gracefully. This behaves
    exactly like bare ``redirectible``: it picks the next free port if the
    requested one is busy and opens a browser unless ``--no-open`` is given.
    """
    from .web import run_web

    run_web(port, open_browser=open_browser)


@app.command("payload-packs")
def payload_packs(
    as_json: Annotated[
        bool, typer.Option("--json", help="Emit the full catalogue as JSON.")
    ] = False,
) -> None:
    """List versioned payload packs, sources, and verification requirements.

    This command only reads local metadata; it does not generate probes or
    perform network requests.
    """
    import json

    from .mutators.packs import (
        PAYLOAD_PACKS,
        PAYLOAD_TECHNIQUES,
        payload_pack_document,
        validate_payload_catalogue,
    )

    validate_payload_catalogue()
    if as_json:
        typer.echo(json.dumps(payload_pack_document(), indent=2, ensure_ascii=False))
        return

    techniques = {technique.id: technique for technique in PAYLOAD_TECHNIQUES}
    for pack in PAYLOAD_PACKS:
        typer.echo(f"{pack.id} v{pack.version} [{pack.status}]")
        typer.echo(f"  {pack.title}")
        typer.echo(f"  {pack.description}")
        for technique_id in pack.technique_ids:
            technique = techniques[technique_id]
            browser = " · browser required" if technique.requires_browser else ""
            typer.echo(
                f"  - {technique.id} ({technique.verification}{browser})"
            )
            typer.echo(f"    {technique.summary}")
            typer.echo(f"    regression: {technique.regression_test}")
        typer.echo("")


@app.command("research-sources")
def research_sources(
    as_json: Annotated[
        bool, typer.Option("--json", help="Emit the complete research catalogue as JSON.")
    ] = False,
) -> None:
    """List curated public research, advisories, bug-bounty reports and lab gaps.

    This command reads version-controlled metadata only. It does not scrape the
    internet or generate/send probes.
    """
    import json

    from .research.catalogue import (
        RESEARCH_SOURCES,
        RESEARCH_TECHNIQUES,
        research_catalogue_document,
        validate_research_catalogue,
    )

    validate_research_catalogue()
    if as_json:
        typer.echo(json.dumps(research_catalogue_document(), indent=2, ensure_ascii=False))
        return

    typer.echo(
        f"Research catalogue v1.0.0 · {len(RESEARCH_SOURCES)} sources · "
        f"{len(RESEARCH_TECHNIQUES)} techniques"
    )
    for source in RESEARCH_SOURCES:
        published = source.published_date or "date not specified"
        cves = f" [{', '.join(source.cve_ids)}]" if source.cve_ids else ""
        typer.echo(
            f"{source.id} · {source.kind} · {source.evidence_grade} · {published}{cves}"
        )
        typer.echo(f"  {source.title} — {source.publisher}")
        typer.echo(f"  {source.url}")
        typer.echo(f"  {source.summary}")
        if source.caveat:
            typer.echo(f"  NOTE: {source.caveat}")

    typer.echo("\nResearch-derived techniques")
    for technique in RESEARCH_TECHNIQUES:
        mutator = f" · mutator={technique.mutator}" if technique.mutator else ""
        typer.echo(f"{technique.id} · {technique.state}{mutator}")
        typer.echo(f"  {technique.summary}")
        typer.echo(f"  validation: {technique.required_validation}")


@app.command()
def version() -> None:
    """Print the installed version."""
    from importlib.metadata import version as _version

    typer.echo(_version("redirectible"))


# A tiny module-global so the scan command can pass its --authorized flag into
# the async runner without threading it through every helper signature.
class _Flag:
    def __init__(self) -> None:
        self._v = False

    def set(self, v: bool) -> None:
        self._v = v

    def get(self) -> bool:
        return self._v


_authorized_flag = _Flag()


if __name__ == "__main__":
    app()
