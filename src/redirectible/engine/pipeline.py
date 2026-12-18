"""Streaming hunt pipeline: discovery, scope+dedup, filter/rank, scan all at once.

The batch hunt (:mod:`redirectible.engine.hunt`) runs each stage to completion
before the next begins. This runs them *concurrently*, joined by bounded queues,
so the moment a source yields its first URL it flows down the pipe and gets
tested while discovery is still going:

    discovery        scope+dedup       filter+rank        scanner pool      reporter
    producers   ─▶   worker       ─▶   worker        ─▶   (N workers)  ─▶   (live)
    (wayback,       (shared seen-    (redirect-cand,    (scan_param via    callback +
     crawl, js,      set, scope       priority queue)    shared limiter &   accumulate
     sitemap…)       gate)                               scoped fetcher)    for report)

**The invariant.** Streaming must find exactly the same confirmed findings as
batch. Parallelising changes performance, not behaviour. Two things guarantee
it: the scope gate and the candidate dedup here are the *same* functions the
batch hunt uses (:func:`~redirectible.engine.scope.Scope.allows`,
:func:`~redirectible.discovery.filter.candidate_key`), and every discovered URL
passes the central scope gate before anything touches the network to test it.

**Backpressure.** Every queue is bounded. A slow scanner fills ``scan_q``; the
filter then blocks on ``put``; ``cand_q`` fills; the scope worker blocks;
``raw_q`` fills; the producers block. Discovery can never outrun testing and
balloon memory.

**Completion.** Each stage closes the next with a sentinel once its input is
exhausted: producers -> one sentinel on ``raw_q``; the scope worker forwards it
as one sentinel on ``cand_q``; the filter worker, on seeing it, emits one
sentinel per scanner onto ``scan_q``; each scanner exits on a sentinel; when all
scanners have exited the reporter is closed with a sentinel on ``findings_q``.
No busy-waiting, no polling.

**Shutdown.** If the optional ``shutdown`` event is set (e.g. on SIGINT), the
producers stop discovering; the sentinel then propagates and every queued item
already past discovery is drained and tested, so the report written so far is
complete and uncorrupted.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from itertools import count
from typing import Protocol

from ..differential.origin import Origin
from ..discovery.active.crawler import CrawlEvent, CrawlSource
from ..discovery.filter import (
    Candidate,
    candidate_key,
    qualifying_params,
    rank_candidates,
    url_template,
)
from ..discovery.param_wordlist import parameter_family
from ..discovery.synth import FuzzConfig, endpoint_synth_candidates
from ..discovery.url_source import SourceError, UrlSource
from .concurrency import SeenSet
from .finding import Finding
from .hunt import HuntResult, ReconSummary, SourceCount
from .probe import ProbeError
from .scope import LiveScope, ScopedFetcher, ScopeView, _host_of

ProgressFn = Callable[[str], None]
FindingFn = Callable[[Finding], None]

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Stat:
    """A live telemetry snapshot emitted as the pipeline runs.

    Two kinds, both carrying every field so a consumer can read whichever it
    cares about:

    * ``kind="source"`` -- one discovery source just finished; ``source`` is its
      key and ``source_urls`` the in-scope URL count it produced.
    * ``kind="funnel"`` -- the discovery->candidate->scan funnel moved;
      ``discovered`` / ``candidates`` / ``scanning`` are the running totals.
    * ``kind="url"`` -- one newly discovered in-scope URL (``url``) just passed
      the scope gate, credited to the ``source`` that first yielded it. Emitted
      live so a front-end can list the surface as it is found.
    * ``kind="offscope"`` -- one distinct **off-scope** URL (``url``) a crawl saw
      referenced. It is surfaced display-only and **never fetched**, so it never
      enters the candidate/scan queues. ``source`` is the crawl that saw it.
    * ``kind="reference"`` / ``kind="crawl"`` -- crawler references and lifecycle
      decisions, including URLs refused by scope or robots before any page fetch.
    * ``kind="classification"`` -- whether an in-scope URL qualified as a real
      redirect candidate, was deduplicated, or hit the candidate cap.
    * ``kind="scan"`` -- candidate scan lifecycle (queued, scanning, completed,
      or unreachable).

    This is read-only telemetry for a live front-end (the TUI/dashboard). It
    never changes which URLs are fetched or which findings are produced, so the
    batch==stream equivalence is untouched whether or not a consumer is attached.
    """

    kind: str
    source: str | None = None
    source_urls: int = 0
    discovered: int = 0
    candidates: int = 0
    scanning: int = 0
    #: Synthetic (active-fuzz) candidates queued so far. 0 when fuzz is off, so a
    #: normal hunt's funnel telemetry is unchanged.
    synth: int = 0
    #: Candidates a scan worker could not reach (transport failures), counted and
    #: skipped rather than crashed on.
    unreachable: int = 0
    #: For ``kind="url"`` / ``kind="offscope"``: the URL. Empty for other kinds.
    url: str = ""
    #: For ``kind="scope"``: the new scope's describe() string. Empty otherwise.
    scope: str = ""
    #: Crawler graph metadata. None/empty for non-crawl events.
    depth: int | None = None
    parent_url: str | None = None
    scope_status: str = ""
    crawl_status: str = ""
    reason: str = ""
    http_status: int | None = None
    content_type: str = ""
    links_found: int = 0
    reference_type: str = ""
    candidate_status: str = ""
    scan_status: str = ""
    param: str = ""
    priority: str = ""
    family: str = ""
    synthetic: bool = False


StatFn = Callable[["Stat"], None]


class ParamScanner(Protocol):
    """The slice of :class:`~redirectible.engine.scanner.Scanner` the pool needs."""

    async def scan_param(
        self,
        entry: str,
        param: str | None,
        trusted_base: Origin,
        *,
        headers: dict[str, str] | None = None,
        synthetic: bool = False,
    ) -> list[Finding]: ...


# Distinct sentinel objects so a ``None`` payload can never be mistaken for one.
class _Sentinel:
    __slots__ = ()


_STOP = _Sentinel()


@dataclass(order=True)
class _ScanItem:
    """A priority-queue entry. Lower ``sort`` is served first; ``seq`` breaks ties.

    ``candidate`` is never compared (``compare=False``), so two items with the
    same priority never force a comparison of :class:`Candidate` objects.
    """

    sort: int
    seq: int
    candidate: Candidate | None = field(default=None, compare=False)


def _noop(_message: str) -> None:
    return None


def _noop_stat(_stat: Stat) -> None:
    return None


@dataclass
class _Counters:
    """Everything the recon summary needs, accumulated as the pipeline runs."""

    union: int = 0  # distinct URLs seen (exact), pre-scope
    discovered: int = 0  # distinct in-scope URLs
    scope_dropped: int = 0  # distinct URLs refused by the scope gate
    qualifying: int = 0  # (url, param) pairs that qualified, pre-dedup
    candidates: int = 0  # distinct real candidates handed to the scanner
    synth: int = 0  # distinct synthetic (active-fuzz) candidates queued
    scanning: int = 0  # candidates a scan worker has picked up
    unreachable: int = 0  # candidates a scan worker could not reach (transport)
    offscope: int = 0  # distinct off-scope URLs referenced (surfaced, never fetched)


async def run_hunt_stream(
    *,
    scope: ScopeView,
    sources: Sequence[UrlSource],
    scanner: ParamScanner,
    trusted_base: Origin,
    scoped: ScopedFetcher,
    seen: SeenSet | None = None,
    workers: int = 4,
    queue_size: int = 64,
    max_candidates: int | None = None,
    fuzz: FuzzConfig | None = None,
    progress: ProgressFn | None = None,
    on_finding: FindingFn | None = None,
    on_stat: StatFn | None = None,
    shutdown: asyncio.Event | None = None,
    promotions: asyncio.Queue[str] | None = None,
    crawl_concurrency: int = 8,
) -> HuntResult:
    """Run the streaming pipeline and return the same :class:`HuntResult` as batch.

    ``on_finding`` is called with each confirmed-or-not finding the instant the
    scanner produces it (the live reporter hooks in here); the returned
    ``HuntResult`` also carries the full, batch-sorted finding list so callers
    can compare or write a final report.

    ``on_stat`` is optional read-only telemetry (per-source counts and the
    discovery->candidate->scan funnel) for a live front-end. Default ``None``
    means it is never called and the pipeline behaves identically, so the
    batch==stream finding equivalence holds with or without a consumer.

    ``promotions`` turns on interactive scope expansion (dashboard only). When a
    queue is given, ``scope`` must be a
    :class:`~redirectible.engine.scope.LiveScope`: each item is an off-scope URL
    the operator chose to promote; its registrable domain is added to scope and
    a fresh depth-10 crawl of that host is seeded through the SAME ``scoped``
    fetcher, so the per-host rate limiter and the scope gate still bound it. The
    run then stays open until ``shutdown`` instead of ending when the initial
    sources drain. When ``promotions`` is ``None`` (the CLI/batch default), the
    termination and findings are exactly as before: scope never widens, so
    batch==stream equivalence is untouched.
    """
    emit = progress or _noop
    emit_stat = on_stat or _noop_stat
    fuzz = fuzz or FuzzConfig()
    seen = seen if seen is not None else SeenSet()
    shutdown = shutdown if shutdown is not None else asyncio.Event()
    counters = _Counters()
    # Pre-sized so each source's count lands at its own index: the recon table
    # lists sources in the order given, not in the order they happen to finish.
    source_counts: list[SourceCount | None] = [None] * len(sources)
    collected_candidates: list[Candidate] = []
    findings: list[Finding] = []
    seq = count()

    # Each raw item carries (url, source_key) so a discovered-URL event can be
    # credited to the source that first yielded it, after the scope gate + dedup.
    raw_q: asyncio.Queue[tuple[str, str] | _Sentinel] = asyncio.Queue(maxsize=queue_size)
    cand_q: asyncio.Queue[str | _Sentinel] = asyncio.Queue(maxsize=queue_size)
    scan_q: asyncio.PriorityQueue[_ScanItem] = asyncio.PriorityQueue(maxsize=queue_size)
    findings_q: asyncio.Queue[Finding | _Sentinel] = asyncio.Queue(maxsize=queue_size)

    def emit_funnel() -> None:
        emit_stat(
            Stat(
                kind="funnel",
                discovered=counters.discovered,
                candidates=counters.candidates,
                scanning=counters.scanning,
                synth=counters.synth,
                unreachable=counters.unreachable,
            )
        )

    # Off-scope surfacing. A crawl calls this for each distinct off-scope URL it
    # sees referenced; it is surfaced display-only and NEVER fetched (it never
    # touches raw_q / cand_q / scan_q). Deduped globally through the shared seen
    # set so the same tracker referenced from many pages is reported once.
    def on_offscope(url: str, _source_url: str) -> None:
        if not seen.first_time(("offscope", url)):
            return
        counters.offscope += 1
        emit_stat(Stat(kind="offscope", url=url, source="crawl"))

    classified_references: set[str] = set()
    # First in-scope source is useful provenance for every URL/parameter pair.
    url_sources: dict[str, str] = {}

    def on_crawl_event(event: CrawlEvent) -> None:
        emit_stat(
            Stat(
                kind=event.kind,
                source="crawl",
                url=event.url,
                depth=event.depth,
                parent_url=event.parent_url,
                scope_status=event.scope_status,
                crawl_status=event.crawl_status,
                reason=event.reason,
                http_status=event.http_status,
                content_type=event.content_type,
                links_found=event.links_found,
                reference_type=event.reference_type,
            )
        )
        # Candidate-shape classification is local URL parsing only. It is
        # intentionally recorded for blocked/off-scope/resource references too;
        # it does not enqueue or authorize any scan request.
        if event.kind == "reference" and event.url not in classified_references:
            classified_references.add(event.url)
            matches = qualifying_params(event.url)
            names = [name for name, _priority in matches]
            emit_stat(
                Stat(
                    kind="classification",
                    source="crawl",
                    url=event.url,
                    candidate_status="reference_qualified" if matches else "not_candidate",
                    reason=(
                        "redirect_like_parameters:" + ",".join(names)
                        if names
                        else "no_redirect_like_query_parameter"
                    ),
                    param=",".join(names),
                )
            )

    def attach_crawl_telemetry(src: UrlSource) -> None:
        if isinstance(src, CrawlSource):
            src.on_offscope = on_offscope
            src.on_event = on_crawl_event

    for s in sources:
        attach_crawl_telemetry(s)

    # Active-fuzz bookkeeping (all touched only inside the single filter worker,
    # so no lock is needed): real params already seen per endpoint template (so a
    # synthesized param never duplicates an observed one), and how many distinct
    # templates have been synthesized (the max_endpoints budget).
    real_by_tpl: dict[str, set[str]] = {}
    synth_tpl_count = 0

    async def produce(index: int, source: UrlSource) -> None:
        produced = 0
        error: str | None = None
        try:
            async for url in source.urls(scope):
                if shutdown.is_set():
                    break
                produced += 1
                await raw_q.put((url, source.key))
        except (SourceError, ProbeError) as exc:
            error = str(exc)
        except Exception as exc:  # noqa: BLE001 - discovery source must not abort the hunt
            # One flaky source is recorded as a zeroed source so the other
            # producers and the scan stages carry on. Sanctioned ONLY here,
            # around a source's own iterator -- never around scan/verify logic.
            _log.warning("discovery source %s failed: %s", source.key, exc, exc_info=True)
            error = f"unexpected: {exc}"
        source_counts[index] = SourceCount(source.key, produced, error)
        note = f" ({error})" if error else ""
        emit(f"{source.key}: {produced} URL(s){note}")
        emit_stat(Stat(kind="source", source=source.key, source_urls=produced))

    async def produce_promoted(source: UrlSource) -> None:
        # A crawl seeded by an operator promote. Same drain loop as produce(),
        # but it is not part of the pre-sized recon table: its URLs are credited
        # to its own key and it reports a progress line, not a SourceCount slot.
        produced = 0
        try:
            async for url in source.urls(scope):
                if shutdown.is_set():
                    break
                produced += 1
                await raw_q.put((url, source.key))
        except (SourceError, ProbeError) as exc:
            emit(f"promoted crawl stopped: {exc}")
            return
        except Exception as exc:  # noqa: BLE001 - a promoted crawl must not abort the hunt
            _log.warning("promoted crawl failed: %s", exc, exc_info=True)
            emit(f"promoted crawl stopped: unexpected: {exc}")
            return
        emit(f"promoted crawl: {produced} URL(s)")

    async def promotion_consumer(
        live: list[asyncio.Task[None]], live_scope: LiveScope
    ) -> None:
        # Drain operator promotions until shutdown. Each item is an off-scope URL
        # the operator chose; widen scope to its registrable domain, seed a fresh
        # depth-10 crawl of that host through the SAME scoped fetcher (so the
        # per-host rate limiter and the scope gate still bound it), and feed the
        # clicked URL straight in (now in scope). A host with no registrable
        # domain cannot be promoted. Promotions after shutdown are ignored.
        assert promotions is not None
        stop = asyncio.create_task(shutdown.wait())
        try:
            while True:
                nxt = asyncio.create_task(promotions.get())
                done, _ = await asyncio.wait(
                    {nxt, stop}, return_when=asyncio.FIRST_COMPLETED
                )
                if stop in done:
                    nxt.cancel()
                    try:
                        await nxt
                    except asyncio.CancelledError:
                        pass
                    return
                url = nxt.result()
                host = _host_of(url)
                registrable = Origin("https", host).registrable_domain
                if registrable is None:
                    emit(f"cannot promote {host or url!r}: no registrable domain")
                    continue
                if live_scope.promote(host):
                    emit(f"scope widened to *.{registrable} (depth-10 crawl seeded)")
                    emit_stat(Stat(kind="scope", scope=live_scope.describe()))
                else:
                    emit(f"re-crawling {host} (*.{registrable} already in scope)")
                crawl = CrawlSource(
                    scoped,
                    start_url=f"https://{host}/",
                    max_depth=10,
                    concurrency=crawl_concurrency,
                    on_offscope=on_offscope,
                )
                live.append(asyncio.create_task(produce_promoted(crawl)))
                # Feed the clicked URL in directly, credited to the promote. Scope
                # was widened above, so the scope gate now admits it.
                await raw_q.put((url, "promote"))
        finally:
            stop.cancel()
            try:
                await stop
            except asyncio.CancelledError:
                pass

    async def produce_all() -> None:
        if promotions is None:
            # CLI/batch path, unchanged: every producer runs, then ONE sentinel
            # closes the scope stage once all have finished (or shutdown stopped
            # them). Scope never widens, so batch==stream equivalence holds.
            await asyncio.gather(*(produce(i, s) for i, s in enumerate(sources)))
            await raw_q.put(_STOP)
            return
        # Interactive path: keep raw_q open past the initial drain so a later
        # promote can still feed it. Producers (initial + promoted) run as
        # tracked tasks; the consumer appends more. Only when shutdown fires do
        # we stop the consumer, await every live producer, and put the single
        # sentinel -- so a promoted crawl is always drained before the pipeline
        # closes.
        if not isinstance(scope, LiveScope):
            raise TypeError("promotions require a LiveScope")
        live: list[asyncio.Task[None]] = [
            asyncio.create_task(produce(i, s)) for i, s in enumerate(sources)
        ]
        consumer = asyncio.create_task(promotion_consumer(live, scope))
        await shutdown.wait()
        await consumer
        await asyncio.gather(*live)
        await raw_q.put(_STOP)

    async def scope_dedup() -> None:
        while True:
            item = await raw_q.get()
            if isinstance(item, _Sentinel):
                await cand_q.put(_STOP)
                return
            url, source_key = item
            # Exact-URL dedup: the same URL from two sources is handled once.
            if not seen.first_time(("url", url)):
                continue
            counters.union += 1
            # Central scope gate -- the hard invariant. No URL is forwarded for
            # testing until it passes, even though every source filters too.
            if not scope.allows(url):
                counters.scope_dropped += 1
                continue
            counters.discovered += 1
            url_sources[url] = source_key
            emit_funnel()
            # Fire-and-forget live event: one newly discovered in-scope URL, with
            # the source that found it. Read-only telemetry, like the funnel.
            emit_stat(Stat(kind="url", url=url, source=source_key))
            await cand_q.put(url)

    async def enqueue(cand: Candidate) -> None:
        # Negative priority => higher CandidatePriority is served first, so
        # auth/SSO candidates are tested first even mid-stream. A fixed +offset on
        # synthetic candidates keeps every one of them behind every real one in
        # the queue (real sort -3..-1, synth 997..999, sentinel 1<<30 last).
        offset = 1000 if cand.synthetic else 0
        await scan_q.put(
            _ScanItem(sort=-int(cand.priority) + offset, seq=next(seq), candidate=cand)
        )
        # Record only after admission to the bounded scan queue. Reference-only
        # classifications never enter the candidate inventory.
        emit_stat(
            Stat(
                kind="candidate",
                source="active-fuzz" if cand.synthetic else url_sources.get(cand.url, ""),
                url=cand.url,
                candidate_status="queued",
                reason=(
                    "synthetic_parameter_injected" if cand.synthetic else "observed_parameter"
                ),
                param=cand.param or "",
                priority=cand.priority.label,
                family=parameter_family(cand.param),
                synthetic=cand.synthetic,
            )
        )

    async def filter_rank() -> None:
        capped = False
        while True:
            item = await cand_q.get()
            if isinstance(item, _Sentinel):
                # One sentinel per scanner so each worker gets exactly one.
                for _ in range(workers):
                    await scan_q.put(_ScanItem(sort=1 << 30, seq=next(seq)))
                return
            url = item
            matches = qualifying_params(url)
            if not matches:
                emit_stat(
                    Stat(
                        kind="classification",
                        url=url,
                        candidate_status="not_candidate",
                        reason="no_redirect_like_query_parameter",
                    )
                )
            else:
                emit_stat(
                    Stat(
                        kind="classification",
                        url=url,
                        candidate_status="qualified",
                        reason=",".join(name for name, _priority in matches),
                    )
                )
            for name, priority in matches:
                counters.qualifying += 1
                if not seen.first_time(("cand", *candidate_key(url, name))):
                    continue
                if fuzz.enabled:
                    real_by_tpl.setdefault(url_template(url), set()).add(name.lower())
                if capped:
                    emit_stat(
                        Stat(
                            kind="candidate",
                            source=url_sources.get(url, ""),
                            url=url,
                            candidate_status="limit_reached",
                            reason="max_candidates_reached",
                            param=name,
                            priority=priority.label,
                            family=parameter_family(name),
                        )
                    )
                    continue
                cand = Candidate(url=url, param=name, priority=priority)
                counters.candidates += 1
                emit_funnel()
                collected_candidates.append(cand)
                await enqueue(cand)
                if max_candidates is not None and counters.candidates >= max_candidates:
                    capped = True

            if fuzz.enabled:
                await synthesize_for(url)

    async def synthesize_for(url: str) -> None:
        """Synthesize fuzz candidates for one endpoint, once per template.

        Gated so each template is synthesized a single time (on its first URL),
        the number of distinct synthesized templates is capped at
        ``max_endpoints``, and the global synthetic total is capped at
        ``max_synth_candidates``. Synthetic candidates flow through the same
        queues, dedup and rate limiter as real ones; only their queue priority
        (behind every real candidate) and their provenance flag differ.
        """
        nonlocal synth_tpl_count
        template = url_template(url)
        if not seen.first_time(("synthtpl", template)):
            return
        if synth_tpl_count >= max(fuzz.max_endpoints, 0):
            return
        synth_tpl_count += 1
        skip = real_by_tpl.get(template, set())
        for cand in endpoint_synth_candidates(url, fuzz, skip_params=skip):
            if counters.synth >= max(fuzz.max_synth_candidates, 0):
                return
            if not seen.first_time(("cand", *candidate_key(cand.url, cand.param, True))):
                continue
            counters.synth += 1
            emit_funnel()
            collected_candidates.append(cand)
            await enqueue(cand)

    async def scan_worker() -> None:
        while True:
            item = await scan_q.get()
            if item.candidate is None:
                return
            cand = item.candidate
            counters.scanning += 1
            emit_funnel()
            emit_stat(
                Stat(
                    kind="scan",
                    source="active-fuzz" if cand.synthetic else url_sources.get(cand.url, ""),
                    url=cand.url,
                    param=cand.param or "",
                    scan_status="scanning",
                    synthetic=cand.synthetic,
                )
            )
            # A transport failure on one candidate is non-fatal: count it and
            # move on. The worker exits ONLY on the _STOP sentinel above. A
            # non-transport exception is a real bug and propagates.
            try:
                group = await scanner.scan_param(
                    cand.url, cand.param, trusted_base, synthetic=cand.synthetic
                )
            except ProbeError as exc:
                counters.unreachable += 1
                emit_funnel()
                emit_stat(
                    Stat(
                        kind="scan",
                        source="active-fuzz" if cand.synthetic else url_sources.get(cand.url, ""),
                        url=cand.url,
                        param=cand.param or "",
                        scan_status="unreachable",
                        reason=str(exc),
                        synthetic=cand.synthetic,
                    )
                )
                continue
            emit_stat(
                Stat(
                    kind="scan",
                    source="active-fuzz" if cand.synthetic else url_sources.get(cand.url, ""),
                    url=cand.url,
                    param=cand.param or "",
                    scan_status="completed",
                    synthetic=cand.synthetic,
                )
            )
            for finding in group:
                await findings_q.put(finding)

    async def scan_pool() -> None:
        await asyncio.gather(*(scan_worker() for _ in range(workers)))
        await findings_q.put(_STOP)

    async def report() -> None:
        confirmed = 0
        while True:
            item = await findings_q.get()
            if isinstance(item, _Sentinel):
                emit(f"{len(findings)} finding(s), {confirmed} confirmed")
                return
            findings.append(item)
            if item.confirmed:
                confirmed += 1
            if on_finding is not None:
                on_finding(item)

    await asyncio.gather(
        produce_all(),
        scope_dedup(),
        filter_rank(),
        scan_pool(),
        report(),
    )

    if counters.scope_dropped:
        emit(f"scope lock dropped {counters.scope_dropped} off-scope URL(s) before testing")

    findings.sort(key=lambda f: (int(f.severity), int(f.confidence_tier)), reverse=True)
    recon = ReconSummary(
        scope=scope.describe(),
        sources=tuple(c for c in source_counts if c is not None),
        discovered=counters.discovered,
        candidates=counters.candidates,
        qualifying=counters.qualifying,
        scope_dropped=counters.scope_dropped,
        scope_refusals=len(scoped.refusals),
        synth_candidates=counters.synth,
        unreachable=counters.unreachable,
    )
    return HuntResult(
        recon=recon,
        candidates=tuple(rank_candidates(collected_candidates)),
        findings=tuple(findings),
    )
