"""Active-fuzz candidate synthesis (opt-in).

Discovery + :mod:`redirectible.discovery.filter` only keep a URL that *already*
carries a redirect-shaped parameter. Real marketing sites expose mostly paramless
pages, so a hunt against them can discover thousands of URLs yet qualify zero
candidates -- correct zero-FP behaviour, but zero recall too.

This module turns discovered endpoints into *synthetic* candidates: it injects
curated redirect parameter names (:data:`SYNTH_PARAMS`) into endpoints that were
never observed to use them, plus one endpoint-only (``param=None``) candidate per
endpoint to unlock the path/header surfaces the scanner already tries with
``needs_param=False``.

It changes nothing downstream. Every synthetic candidate flows through the exact
same scope gate, rate limiter, L0 gate and L0-L4 ladder + negative controls +
canary as a real one, so zero-FP is preserved by construction. Synthesis only
decides *which* (endpoint, param) pairs become candidates; the
:class:`~redirectible.discovery.filter.Candidate.synthetic` flag records that the
parameter was injected, not observed, so reports can say so honestly.

Cost is bounded three ways: endpoints are template-deduplicated first (the
thousands of ``/blog/<slug>`` pages collapse to one), only the top
``max_endpoints`` templates are synthesized on, and the total is hard-capped at
``max_synth_candidates`` keeping the highest-priority candidates. The scanner's
own 2-probe L0 gate is the real runtime cost control; these caps bound the worst
case.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..engine.finding import AUTH_PARAMS
from .filter import Candidate, CandidatePriority, _is_auth_path, url_template
from .param_wordlist import SYNTH_PARAMS

__all__ = ["FuzzConfig", "endpoint_synth_candidates", "synthesize_candidates"]


@dataclass(frozen=True)
class FuzzConfig:
    """Active-fuzz settings. Disabled by default: synthesis runs only when on.

    * ``synth_params`` -- the injected names, in priority order (auth-flavoured
      first). Defaults to :data:`SYNTH_PARAMS`.
    * ``max_synth_candidates`` -- hard cap on synthetic candidates in total.
    * ``max_endpoints`` -- cap on unique endpoint templates synthesized on.
    """

    enabled: bool = False
    synth_params: tuple[str, ...] = SYNTH_PARAMS
    max_synth_candidates: int = 2000
    max_endpoints: int = 400

    @property
    def synth_param_list(self) -> tuple[str, ...]:
        """The injected names, de-duplicated (case-insensitively) in order."""
        seen: set[str] = set()
        ordered: list[str] = []
        for name in self.synth_params:
            low = name.lower()
            if low not in seen:
                seen.add(low)
                ordered.append(name)
        return tuple(ordered)


def _synth_priority(param: str | None, *, auth_path: bool) -> CandidatePriority:
    """Rank for a synthetic (endpoint, param): auth name or auth path floats up.

    A synthetic param has no observed value, so ``URL_SHAPED`` never applies: it
    is either ``AUTH`` (auth-flavoured name or auth endpoint) or ``WORDLIST``.
    """
    if auth_path or (param is not None and param.strip().lower() in AUTH_PARAMS):
        return CandidatePriority.AUTH
    return CandidatePriority.WORDLIST


def endpoint_synth_candidates(
    url: str,
    config: FuzzConfig,
    *,
    skip_params: Iterable[str] = (),
) -> list[Candidate]:
    """Synthetic candidates for one endpoint (no dedup/budget -- caller's job).

    Emits one ``param=None`` endpoint-only candidate (path + header surfaces),
    then one per name in ``config.synth_param_list`` whose lowercased form is not
    in ``skip_params`` (a param a *real* candidate already covers on this
    endpoint, so synthesis never duplicates a scan of a param that genuinely
    exists).
    """
    auth_path = _is_auth_path(urlsplit(url).path)
    skip = {p.lower() for p in skip_params}
    out: list[Candidate] = [
        Candidate(
            url=url,
            param=None,
            priority=_synth_priority(None, auth_path=auth_path),
            synthetic=True,
        )
    ]
    for name in config.synth_param_list:
        if name.lower() in skip:
            continue
        out.append(
            Candidate(
                url=url,
                param=name,
                priority=_synth_priority(name, auth_path=auth_path),
                synthetic=True,
            )
        )
    return out


@dataclass
class _Endpoint:
    """One unique endpoint template, with the first URL that showed it."""

    template: str
    representative: str
    auth_path: bool
    real_params: set[str] = field(default_factory=set)


def synthesize_candidates(
    urls: Iterable[str],
    config: FuzzConfig,
    real_candidates: Iterable[Candidate] = (),
) -> list[Candidate]:
    """Turn discovered endpoints into a budgeted, ranked list of synth candidates.

    Steps, in order:

    1. **Template-dedup** the discovered URLs, so near-duplicate pages collapse
       to one endpoint (the first URL seen is the representative).
    2. **Skip real-covered params.** A ``(template, param)`` a real candidate
       already covers is not re-synthesized.
    3. **Pick endpoints by priority.** Auth-path endpoints first, then
       deterministically by template; take the top ``max_endpoints``.
    4. **Synthesize** one ``param=None`` candidate plus one per synth param per
       chosen endpoint.
    5. **Hard-cap** the total at ``max_synth_candidates``, keeping the
       highest-priority (auth-first) candidates.

    The result is ranked (all synthetic, so auth-first among themselves); callers
    append it after the real candidates and re-rank, where the ``synthetic`` key
    keeps every real candidate ahead of every synthetic one.
    """
    if not config.enabled:
        return []

    endpoints: dict[str, _Endpoint] = {}
    for url in urls:
        template = url_template(url)
        existing = endpoints.get(template)
        if existing is None:
            endpoints[template] = _Endpoint(
                template=template,
                representative=url,
                auth_path=_is_auth_path(urlsplit(url).path),
            )

    for cand in real_candidates:
        ep = endpoints.get(url_template(cand.url))
        if ep is not None and cand.param is not None:
            ep.real_params.add(cand.param.lower())

    # Auth-path endpoints first, then deterministically by template.
    chosen = sorted(
        endpoints.values(), key=lambda e: (not e.auth_path, e.template)
    )[: max(config.max_endpoints, 0)]

    synth: list[Candidate] = []
    for ep in chosen:
        synth.extend(
            endpoint_synth_candidates(
                ep.representative, config, skip_params=ep.real_params
            )
        )

    # Highest priority first (auth before wordlist), then stable, then cap.
    synth.sort(key=lambda c: (-int(c.priority), c.url, c.param or ""))
    cap = max(config.max_synth_candidates, 0)
    return synth[:cap]
