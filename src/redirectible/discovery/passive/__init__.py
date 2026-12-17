"""Passive discovery: find URLs from third-party archives, without touching the target.

Each provider implements :class:`~redirectible.discovery.url_source.UrlSource` and
drops off-scope URLs at the source. They are registered by their ``--sources`` key.

These hosts are not reachable from the build sandbox, so they are validated with
``respx`` mocks over recorded fixtures rather than live calls (see ``tests/``).
"""

from __future__ import annotations

from collections.abc import Callable

import httpx

from ..url_source import UrlSource
from .commoncrawl import CommonCrawlSource
from .otx import OtxSource
from .urlscan import UrlScanSource
from .wayback import WaybackSource

PassiveFactory = Callable[[httpx.AsyncClient], UrlSource]

# --sources key -> builder. Keys match the CLI tokens (w, cc, urlscan, otx).
PASSIVE_SOURCES: dict[str, PassiveFactory] = {
    "w": WaybackSource,
    "cc": CommonCrawlSource,
    "urlscan": UrlScanSource,
    "otx": OtxSource,
}

__all__ = [
    "PASSIVE_SOURCES",
    "CommonCrawlSource",
    "OtxSource",
    "PassiveFactory",
    "UrlScanSource",
    "WaybackSource",
]
