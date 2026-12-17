"""The URL-source protocol shared by passive and active discovery.

A :class:`UrlSource` turns a locked :class:`~redirectible.engine.scope.Scope`
into a stream of candidate URLs. Every source drops off-scope URLs *at the
source*, so nothing off-scope is ever handed downstream.

This is deliberately distinct from :class:`redirectible.discovery.DiscoveryProvider`,
which yields :class:`~redirectible.discovery.ParamCandidate` objects for one URL.
A :class:`UrlSource` finds the URLs themselves; the param provider then decides
what to test on each.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Protocol

from ..engine.scope import Scope


class UrlSource(Protocol):
    """A named source of in-scope candidate URLs.

    Implementations are async generators: ``async for url in source.urls(scope)``.
    ``key`` is the short token used by ``--sources`` (e.g. ``"w"``, ``"crawl"``).
    """

    key: str

    def urls(self, scope: Scope) -> AsyncIterator[str]:
        """Yield in-scope URLs discovered for ``scope``. Off-scope URLs are dropped here."""
        ...


class SourceError(RuntimeError):
    """A discovery source could not complete (network, bad response, give-up after retries).

    The hunt orchestrator catches this per source so one dead source never sinks the run.
    """
